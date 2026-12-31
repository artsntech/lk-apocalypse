package static

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"lk-apocalypse/internal/report"
)

func runASTAudit(repoDir, repoName, commit string) []report.Finding {
	var tickerFindings []report.Finding
	var lockFindings []report.Finding
	fset := token.NewFileSet()

	_ = filepath.WalkDir(repoDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" || strings.HasSuffix(name, "fakes") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil
		}
		relPath, _ := filepath.Rel(repoDir, path)
		relPath = filepath.ToSlash(relPath)

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || strings.HasPrefix(fn.Name.Name, "Lock") {
				continue
			}
			t, l := inspectFuncAST(fset, fn, repoName, commit, relPath)
			tickerFindings = append(tickerFindings, t...)
			lockFindings = append(lockFindings, l...)
		}
		return nil
	})

	return append(tickerFindings, lockFindings...)
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	default:
		return ""
	}
}

func inspectFuncAST(fset *token.FileSet, fn *ast.FuncDecl, repoName, commit, relPath string) ([]report.Finding, []report.Finding) {
	var tickerFindings []report.Finding
	var lockFindings []report.Finding

	hasNewTicker := false
	hasTickerStop := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "NewTicker" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
						hasNewTicker = true
					}
				} else if sel.Sel.Name == "Stop" {
					hasTickerStop = true
				}
			}
		}
		return true
	})

	pos := fset.Position(fn.Pos())
	loc := fmt.Sprintf("%s:%d", relPath, pos.Line)
	if hasNewTicker && !hasTickerStop {
		tickerFindings = append(tickerFindings, report.Finding{
			Kind:       report.FindingKind("AST_TICKER_LEAK"),
			Repo:       repoName,
			Commit:     commit,
			Package:    loc,
			Test:       fn.Name.Name,
			Summary:    fmt.Sprintf("time.NewTicker() without visible Stop() in %s", loc),
			StackTrace: fmt.Sprintf("File: %s\nFunction: %s", loc, fn.Name.Name),
		})
	}

	deferredUnlocks := make(map[string]bool)

	var checkStmts func(stmts []ast.Stmt, curLock string) string
	checkStmts = func(stmts []ast.Stmt, curLock string) string {
		for _, stmt := range stmts {
			switch s := stmt.(type) {
			case *ast.ExprStmt:
				if call, ok := s.X.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						target := exprString(sel.X)
						if sel.Sel.Name == "Lock" && target != "" {
							curLock = target
						} else if (sel.Sel.Name == "Unlock" && target == curLock) || strings.HasSuffix(sel.Sel.Name, "Locked") {
							curLock = ""
						}
					}
				}
			case *ast.DeferStmt:
				if sel, ok := s.Call.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Unlock" {
						deferredUnlocks[exprString(sel.X)] = true
					}
				}
			case *ast.ReturnStmt:
				if curLock != "" && !deferredUnlocks[curLock] {
					retLine := fset.Position(s.Pos()).Line
					lockFindings = append(lockFindings, report.Finding{
						Kind:       report.FindingKind("AST_DEADLOCK_RETURN"),
						Repo:       repoName,
						Commit:     commit,
						Package:    fmt.Sprintf("%s:%d", relPath, retLine),
						Test:       fn.Name.Name,
						Summary:    fmt.Sprintf("Return at %s:%d while %s.Lock() is still held (no defer Unlock)", relPath, retLine, curLock),
						StackTrace: fmt.Sprintf("File: %s:%d\nFunction: %s\nLocked mutex: %s", relPath, retLine, fn.Name.Name, curLock),
					})
				}
			case *ast.IfStmt:
				checkStmts(s.Body.List, curLock)
				if s.Else != nil {
					switch el := s.Else.(type) {
					case *ast.BlockStmt:
						checkStmts(el.List, curLock)
					case *ast.IfStmt:
						checkStmts([]ast.Stmt{el}, curLock)
					}
				}
			}
		}
		return curLock
	}

	checkStmts(fn.Body.List, "")
	return tickerFindings, lockFindings
}

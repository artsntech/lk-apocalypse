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
	var findings []report.Finding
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
			findings = append(findings, inspectFuncAST(fset, fn, repoName, commit, relPath)...)
		}
		return nil
	})

	return findings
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

func inspectFuncAST(fset *token.FileSet, fn *ast.FuncDecl, repoName, commit, relPath string) []report.Finding {
	var findings []report.Finding

	hasNewTicker := false
	hasTickerStop := false
	hasHTTPDo := false
	hasBodyClose := false
	hasTimeAfterInLoop := false
	loopDepth := 0

	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			loopDepth++
			ast.Inspect(x, func(child ast.Node) bool {
				if child == x {
					return true
				}
				walk(child)
				return false
			})
			loopDepth--
			return
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				pkgName := exprString(sel.X)
				switch sel.Sel.Name {
				case "NewTicker":
					if pkgName == "time" {
						hasNewTicker = true
					}
				case "After":
					if pkgName == "time" && loopDepth > 0 {
						hasTimeAfterInLoop = true
					}
				case "Stop":
					hasTickerStop = true
				case "Do", "Get", "Post":
					if strings.Contains(strings.ToLower(pkgName), "http") || strings.Contains(strings.ToLower(pkgName), "client") {
						hasHTTPDo = true
					}
				case "Close":
					if strings.HasSuffix(pkgName, ".Body") || pkgName == "resp.Body" || pkgName == "res.Body" {
						hasBodyClose = true
					}
				}
			}
		}
		ast.Inspect(n, func(child ast.Node) bool {
			if child == n {
				return true
			}
			walk(child)
			return false
		})
	}
	walk(fn.Body)

	pos := fset.Position(fn.Pos())
	loc := fmt.Sprintf("%s:%d", relPath, pos.Line)

	if hasNewTicker && !hasTickerStop {
		findings = append(findings, report.Finding{
			Kind:       report.FindingKind("AST_TICKER_LEAK"),
			Repo:       repoName,
			Commit:     commit,
			Package:    loc,
			Test:       fn.Name.Name,
			Summary:    fmt.Sprintf("time.NewTicker() without visible Stop() in %s", loc),
			StackTrace: fmt.Sprintf("File: %s\nFunction: %s", loc, fn.Name.Name),
		})
	}

	if hasTimeAfterInLoop {
		findings = append(findings, report.Finding{
			Kind:       report.FindingKind("AST_TIME_AFTER_LOOP"),
			Repo:       repoName,
			Commit:     commit,
			Package:    loc,
			Test:       fn.Name.Name,
			Summary:    fmt.Sprintf("time.After() called inside loop in %s (use time.NewTimer + Reset/Stop)", loc),
			StackTrace: fmt.Sprintf("File: %s\nFunction: %s", loc, fn.Name.Name),
		})
	}

	if hasHTTPDo && !hasBodyClose {
		findings = append(findings, report.Finding{
			Kind:       report.FindingKind("AST_HTTP_BODY_LEAK"),
			Repo:       repoName,
			Commit:     commit,
			Package:    loc,
			Test:       fn.Name.Name,
			Summary:    fmt.Sprintf("HTTP request without visible Body.Close() in %s", loc),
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
					findings = append(findings, report.Finding{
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
	return findings
}

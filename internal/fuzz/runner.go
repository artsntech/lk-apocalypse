package fuzz

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"lk-apocalypse/internal/report"
)

var fuzzFuncRe = regexp.MustCompile(`(?m)^func (Fuzz[A-Za-z0-9_]+)\s*\(`)

type Target struct {
	RepoPath string
	RepoName string
	Commit   string
	PkgRel   string
	FuncName string
}

func Discover(repos []string) []Target {
	var targets []Target
	for _, repoPath := range repos {
		absPath, err := filepath.Abs(repoPath)
		if err != nil {
			absPath = repoPath
		}
		repoName := filepath.Base(absPath)
		commit := gitShortCommit(absPath)

		_ = filepath.WalkDir(absPath, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			matches := fuzzFuncRe.FindAllSubmatch(raw, -1)
			if len(matches) == 0 {
				return nil
			}
			relDir, err := filepath.Rel(absPath, filepath.Dir(path))
			if err != nil {
				return nil
			}
			pkgRel := "./" + filepath.ToSlash(relDir)
			for _, m := range matches {
				targets = append(targets, Target{
					RepoPath: absPath,
					RepoName: repoName,
					Commit:   commit,
					PkgRel:   pkgRel,
					FuncName: string(m[1]),
				})
			}
			return nil
		})
	}
	return targets
}

func Run(ctx context.Context, repos []string, fuzzTime time.Duration) []report.Finding {
	if fuzzTime <= 0 {
		fuzzTime = 10 * time.Second
	}
	targets := Discover(repos)
	fmt.Printf("🧬 [FUZZ] Discovered %d Fuzz* targets across %d repos (fuzztime=%s each)\n", len(targets), len(repos), fuzzTime)

	var findings []report.Finding
	for _, t := range targets {
		start := time.Now()
		cmd := exec.CommandContext(ctx, "go", "test", "-run=^$", "-fuzz=^"+t.FuncName+"$", "-fuzztime="+fuzzTime.String(), t.PkgRel)
		cmd.Dir = t.RepoPath
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")

		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		output := out.String()

		if strings.Contains(output, "https://github.com") || strings.Contains(output, "pkg-config") || strings.Contains(output, "opus.h") {
			fmt.Printf("   ⏭️  [%s] %s/%s skipped (CGo dependency)\n", t.RepoName, t.PkgRel, t.FuncName)
			continue
		}

		if err != nil || strings.Contains(output, "--- FAIL:") || strings.Contains(output, "panic:") {
			fmt.Printf("   🚨 [%s] %s/%s CRASHED [%s]\n", t.RepoName, t.PkgRel, t.FuncName, time.Since(start).Round(time.Millisecond))
			findings = append(findings, report.Finding{
				Kind:       report.FindingKind("FUZZ_CRASH"),
				Repo:       t.RepoName,
				Commit:     t.Commit,
				Package:    t.PkgRel,
				Test:       t.FuncName,
				Summary:    fmt.Sprintf("Fuzz target %s crashed or failed", t.FuncName),
				StackTrace: output,
			})
		} else {
			fmt.Printf("   ✅ [%s] %s/%s clean [%s]\n", t.RepoName, t.PkgRel, t.FuncName, time.Since(start).Round(time.Millisecond))
		}
	}
	return findings
}

func gitShortCommit(repoDir string) string {
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

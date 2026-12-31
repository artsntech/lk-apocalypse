package static

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"lk-apocalypse/internal/report"
)

func Run(ctx context.Context, repos []string) []report.Finding {
	var findings []report.Finding
	hasStaticcheck := false
	if _, err := exec.LookPath("staticcheck"); err == nil {
		hasStaticcheck = true
	}

	for _, repoPath := range repos {
		absPath, err := filepath.Abs(repoPath)
		if err != nil {
			absPath = repoPath
		}
		repoName := filepath.Base(absPath)
		commit := gitShortCommit(absPath)
		start := time.Now()
		if _, err := os.Stat(filepath.Join(absPath, "go.mod")); err != nil {
			continue
		}
		fmt.Printf("🔎 [VET] Auditing %s @ %s...\n", repoName, commit)

		vetFindings := runGoVet(ctx, absPath, repoName, commit)
		astFindings := runASTAudit(absPath, repoName, commit)
		findings = append(findings, vetFindings...)
		findings = append(findings, astFindings...)

		scCount := 0
		if hasStaticcheck {
			scFindings := runStaticcheck(ctx, absPath, repoName, commit)
			scCount = len(scFindings)
			findings = append(findings, scFindings...)
		}

		fmt.Printf("   📋 [%s] go vet=%d, ast=%d, staticcheck=%d [%s]\n",
			repoName, len(vetFindings), len(astFindings), scCount, time.Since(start).Round(time.Millisecond))
	}
	return findings
}

func runGoVet(ctx context.Context, repoDir, repoName, commit string) []report.Finding {
	cmd := exec.CommandContext(ctx, "go", "vet", "./...")
	cmd.Dir = repoDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()

	var findings []report.Finding
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "package ") ||
			strings.HasPrefix(line, "imports ") ||
			strings.HasPrefix(line, "go: ") ||
			strings.Contains(line, "build constraints exclude all Go files") ||
			strings.Contains(line, "pattern templates: no matching files") ||
			strings.Contains(line, "pkg-config") ||
			strings.Contains(line, "opus.h") {
			continue
		}
		findings = append(findings, report.Finding{
			Kind:       report.FindingKind("GO_VET"),
			Repo:       repoName,
			Commit:     commit,
			Package:    repoName,
			Summary:    line,
			StackTrace: line,
		})
	}
	return findings
}

func runStaticcheck(ctx context.Context, repoDir, repoName, commit string) []report.Finding {
	cmd := exec.CommandContext(ctx, "staticcheck", "./...")
	cmd.Dir = repoDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()

	var findings []report.Finding
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "https://github.com") || strings.Contains(line, "pkg-config") {
			continue
		}
		findings = append(findings, report.Finding{
			Kind:       report.FindingKind("STATICCHECK"),
			Repo:       repoName,
			Commit:     commit,
			Package:    repoName,
			Summary:    line,
			StackTrace: line,
		})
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

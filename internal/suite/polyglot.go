package suite

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"lk-apocalypse/internal/report"
)

func detectRepoKind(repoDir string) string {
	if _, err := os.Stat(filepath.Join(repoDir, "go.mod")); err == nil {
		return "go"
	}
	if _, err := os.Stat(filepath.Join(repoDir, "pyproject.toml")); err == nil {
		return "python"
	}
	if _, err := os.Stat(filepath.Join(repoDir, "package.json")); err == nil {
		return "node"
	}
	return "unknown"
}

func runPythonRepo(ctx context.Context, repoDir, repoName, commit string, timeout time.Duration) (report.RepoSummary, []report.Finding) {
	start := time.Now()
	summary := report.RepoSummary{Name: repoName, Path: repoDir, Commit: commit}
	var findings []report.Finding

	var cmd *exec.Cmd
	if _, err := exec.LookPath("uv"); err == nil {
		cmd = exec.CommandContext(ctx, "uv", "run", "pytest", "--unit", "-q")
	} else {
		cmd = exec.CommandContext(ctx, "pytest", "--unit", "-q")
	}
	cmd.Dir = repoDir

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	output := out.String()

	summary.PackagesTested = 1
	summary.Duration = time.Since(start)
	if err != nil {
		summary.Failed = 1
		findings = append(findings, report.Finding{
			Kind:       report.KindTestFail,
			Repo:       repoName,
			Commit:     commit,
			Package:    "pytest",
			Summary:    "Python unit suite failed",
			StackTrace: trimStack(output),
		})
		fmt.Printf("   🚨 [%s] pytest failed [%s]\n", repoName, summary.Duration.Round(time.Millisecond))
	} else {
		summary.Passed = 1
		fmt.Printf("   ✅ [%s] pytest passed [%s]\n", repoName, summary.Duration.Round(time.Millisecond))
	}
	return summary, findings
}

func runNodeRepo(ctx context.Context, repoDir, repoName, commit string) (report.RepoSummary, []report.Finding) {
	start := time.Now()
	summary := report.RepoSummary{Name: repoName, Path: repoDir, Commit: commit}
	var findings []report.Finding

	tool := "pnpm"
	if _, err := exec.LookPath("pnpm"); err != nil {
		tool = "npm"
	}
	cmd := exec.CommandContext(ctx, tool, "test")
	cmd.Dir = repoDir

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	output := out.String()

	summary.PackagesTested = 1
	summary.Duration = time.Since(start)
	if err != nil {
		summary.Failed = 1
		findings = append(findings, report.Finding{
			Kind:       report.KindTestFail,
			Repo:       repoName,
			Commit:     commit,
			Package:    tool + " test",
			Summary:    "Node/TS test suite failed",
			StackTrace: trimStack(output),
		})
		fmt.Printf("   🚨 [%s] %s test failed [%s]\n", repoName, tool, summary.Duration.Round(time.Millisecond))
	} else {
		summary.Passed = 1
		fmt.Printf("   ✅ [%s] %s test passed [%s]\n", repoName, tool, summary.Duration.Round(time.Millisecond))
	}
	return summary, findings
}

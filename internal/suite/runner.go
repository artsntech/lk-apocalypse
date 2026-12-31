package suite

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lk-apocalypse/internal/report"
)

type Options struct {
	Repos       []string
	Race        bool
	Shuffle     bool
	Count       int
	Timeout     time.Duration
	Concurrency int
	PkgFilter   string
}

type goTestEvent struct {
	Time    time.Time `json:"Time"`
	Action  string    `json:"Action"`
	Package string    `json:"Package"`
	Test    string    `json:"Test"`
	Elapsed float64   `json:"Elapsed"`
	Output  string    `json:"Output"`
}

func HasCCompiler() bool {
	_, err := exec.LookPath("gcc")
	if err == nil {
		return true
	}
	_, err = exec.LookPath("clang")
	return err == nil
}

func Run(ctx context.Context, opts Options) ([]report.RepoSummary, []report.Finding) {
	if opts.Count <= 0 {
		opts.Count = 1
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Minute
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Race && !HasCCompiler() {
		fmt.Println("⚠️  [SUITE] No C compiler (gcc/clang) found in PATH; disabling -race on this host (install mingw-w64-ucrt-x86_64-gcc or run in Linux/WSL for -race).")
		opts.Race = false
	}

	var summaries []report.RepoSummary
	var allFindings []report.Finding

	for _, repoPath := range opts.Repos {
		absPath, err := filepath.Abs(repoPath)
		if err != nil {
			absPath = repoPath
		}
		repoName := filepath.Base(absPath)
		commit := gitShortCommit(absPath)
		start := time.Now()

		fmt.Printf("📦 [SUITE] Scanning repo %s (%s) @ %s...\n", repoName, absPath, commit)
		switch detectRepoKind(absPath) {
		case "python":
			sum, f := runPythonRepo(ctx, absPath, repoName, commit, opts.Timeout)
			summaries = append(summaries, sum)
			allFindings = append(allFindings, f...)
			continue
		case "node":
			sum, f := runNodeRepo(ctx, absPath, repoName, commit)
			summaries = append(summaries, sum)
			allFindings = append(allFindings, f...)
			continue
		}
		pkgs, err := listPackages(absPath, opts.PkgFilter)
		if err != nil {
			fmt.Printf("⚠️  [SUITE] Failed to list packages in %s: %v\n", repoName, err)
			continue
		}

		summary := report.RepoSummary{
			Name:   repoName,
			Path:   absPath,
			Commit: commit,
		}

		var mu sync.Mutex
		sem := make(chan struct{}, opts.Concurrency)
		var wg sync.WaitGroup

		for _, pkg := range pkgs {
			wg.Add(1)
			go func(pkgPath string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				pkgStart := time.Now()
				res := runPackageTests(ctx, absPath, repoName, commit, pkgPath, opts)
				if res.skippedCGo && opts.Race {
					noRaceOpts := opts
					noRaceOpts.Race = false
					res = runPackageTests(ctx, absPath, repoName, commit, pkgPath, noRaceOpts)
				}
				mu.Lock()
				defer mu.Unlock()

				if res.skippedCGo {
					summary.PackagesSkipped++
					return
				}
				summary.PackagesTested++
				summary.Passed += res.passed
				summary.Failed += res.failed
				summary.Races += res.races
				summary.Panics += res.panics
				allFindings = append(allFindings, res.findings...)

				statusIcon := "✅"
				if res.races > 0 || res.panics > 0 || res.failed > 0 {
					statusIcon = "🚨"
				} else if res.buildFailed {
					statusIcon = "⚠️ "
				}
				fmt.Printf("   %s [%s] %s (pass=%d fail=%d race=%d panic=%d) [%s]\n",
					statusIcon, repoName, pkgPath, res.passed, res.failed, res.races, res.panics,
					time.Since(pkgStart).Round(time.Millisecond))
			}(pkg)
		}

		wg.Wait()
		summary.Duration = time.Since(start)
		summaries = append(summaries, summary)
	}

	return summaries, allFindings
}

type pkgResult struct {
	skippedCGo  bool
	buildFailed bool
	passed      int
	failed      int
	races       int
	panics      int
	findings    []report.Finding
}

func runPackageTests(ctx context.Context, repoDir, repoName, commit, pkg string, opts Options) pkgResult {
	return runPackageTestsWithRun(ctx, repoDir, repoName, commit, pkg, "", opts)
}

func runPackageTestsWithRun(ctx context.Context, repoDir, repoName, commit, pkg, runPattern string, opts Options) pkgResult {
	args := []string{"test", "-json", fmt.Sprintf("-count=%d", opts.Count), fmt.Sprintf("-timeout=%s", opts.Timeout)}
	if runPattern != "" {
		args = append(args, "-run="+runPattern)
	}
	if opts.Race {
		args = append(args, "-race")
	}
	if opts.Shuffle {
		args = append(args, "-shuffle=on")
	}
	args = append(args, pkg)

	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = repoDir
	if opts.Race {
		cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()

	var res pkgResult
	var pkgBuf strings.Builder
	testLogs := make(map[string]*strings.Builder)
	hasRace := false
	hasPanic := false

	scanner := bufio.NewScanner(bytes.NewReader(stdout.Bytes()))
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		var ev goTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			pkgBuf.Write(line)
			pkgBuf.WriteByte('\n')
			continue
		}

		if ev.Output != "" {
			pkgBuf.WriteString(ev.Output)
			if ev.Test != "" {
				b, ok := testLogs[ev.Test]
				if !ok {
					b = &strings.Builder{}
					testLogs[ev.Test] = b
				}
				b.WriteString(ev.Output)
			}
			if strings.Contains(ev.Output, "WARNING: DATA RACE") {
				hasRace = true
			}
			if strings.Contains(ev.Output, "panic:") || strings.Contains(ev.Output, "fatal error:") {
				hasPanic = true
			}
		}

		switch ev.Action {
		case "pass":
			if ev.Test != "" {
				res.passed++
			}
		case "fail":
			if ev.Test != "" {
				res.failed++
				logStr := ""
				if b, ok := testLogs[ev.Test]; ok {
					logStr = b.String()
				}
				kind := report.KindTestFail
				summary := fmt.Sprintf("Test %s failed", ev.Test)
				if strings.Contains(logStr, "WARNING: DATA RACE") {
					kind = report.KindDataRace
					summary = fmt.Sprintf("Data race detected in %s", ev.Test)
				} else if strings.Contains(logStr, "panic:") || strings.Contains(logStr, "fatal error:") {
					kind = report.KindPanic
					summary = fmt.Sprintf("Panic in %s", ev.Test)
				}
				res.findings = append(res.findings, report.Finding{
					Kind:       kind,
					Repo:       repoName,
					Commit:     commit,
					Package:    pkg,
					Test:       ev.Test,
					Summary:    summary,
					StackTrace: trimStack(logStr),
				})
			}
		}
	}

	fullOutput := pkgBuf.String() + "\n" + stderr.String()
	if isMissingCGoDependency(fullOutput) {
		return pkgResult{skippedCGo: true}
	}
	if runErr != nil && res.passed == 0 && res.failed == 0 && !hasRace && !hasPanic {
		res.buildFailed = true
	}

	if hasRace {
		res.races = strings.Count(fullOutput, "WARNING: DATA RACE")
		if len(res.findings) == 0 {
			res.findings = append(res.findings, report.Finding{
				Kind:       report.KindDataRace,
				Repo:       repoName,
				Commit:     commit,
				Package:    pkg,
				Summary:    "Data race detected outside individual subtest",
				StackTrace: trimStack(fullOutput),
			})
		}
	}
	if hasPanic {
		res.panics++
		if len(res.findings) == 0 {
			res.findings = append(res.findings, report.Finding{
				Kind:       report.KindPanic,
				Repo:       repoName,
				Commit:     commit,
				Package:    pkg,
				Summary:    "Package-level panic or fatal error",
				StackTrace: trimStack(fullOutput),
			})
		}
	}

	return res
}

func isMissingCGoDependency(out string) bool {
	return strings.Contains(out, "https://github.com") ||
		strings.Contains(out, "pkg-config") ||
		strings.Contains(out, "C compiler") ||
		strings.Contains(out, "exec: \"gcc\"") ||
		strings.Contains(out, "cgo: C compiler") ||
		strings.Contains(out, "No such file or directory") ||
		strings.Contains(out, "opus.h")
}

func trimStack(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 80 {
		lines = lines[:80]
		lines = append(lines, "... (truncated)")
	}
	return strings.Join(lines, "\n")
}

func listPackages(repoDir, filter string) ([]string, error) {
	cmd := exec.Command("go", "list", "-e", "./...")
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var pkgs []string
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		if filter != "" && !strings.Contains(p, filter) {
			continue
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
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

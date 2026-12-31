package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lk-apocalypse/internal/report"
)

func Replay(ctx context.Context, reportPath string, repoRoots []string, repeatCount int) ([]report.RepoSummary, []report.Finding, error) {
	if repeatCount <= 0 {
		repeatCount = 5
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, nil, err
	}
	var prev report.AuditReport
	if err := json.Unmarshal(raw, &prev); err != nil {
		return nil, nil, err
	}

	repoMap := make(map[string]string)
	for _, r := range repoRoots {
		abs, err := filepath.Abs(r)
		if err != nil {
			abs = r
		}
		repoMap[filepath.Base(abs)] = abs
	}

	type targetKey struct {
		repo string
		pkg  string
		test string
	}
	seen := make(map[targetKey]bool)
	var findings []report.Finding
	var summaries []report.RepoSummary

	fmt.Printf("🔁 [REPLAY] Re-running failing/racy targets from %s (count=%d, -race=true)\n", reportPath, repeatCount)

	for _, f := range prev.Findings {
		if f.Test == "" || f.Package == "" {
			continue
		}
		k := targetKey{repo: f.Repo, pkg: f.Package, test: f.Test}
		if seen[k] {
			continue
		}
		seen[k] = true

		repoDir, ok := repoMap[f.Repo]
		if !ok {
			fmt.Printf("   ⚠️  [REPLAY] Repo %s not found in -repos\n", f.Repo)
			continue
		}
		commit := gitShortCommit(repoDir)
		start := time.Now()
		res := runSingleTest(ctx, repoDir, f.Repo, commit, f.Package, f.Test, repeatCount)
		summaries = append(summaries, report.RepoSummary{
			Name:           f.Repo,
			Path:           repoDir,
			Commit:         commit,
			PackagesTested: 1,
			Passed:         res.passed,
			Failed:         res.failed,
			Races:          res.races,
			Panics:         res.panics,
			Duration:       time.Since(start),
		})
		findings = append(findings, res.findings...)

		icon := "✅ FIXED"
		if res.races > 0 || res.panics > 0 || res.failed > 0 {
			icon = "🚨 REPRODUCED"
		}
		fmt.Printf("   %s [%s] %s -run ^%s$ (pass=%d fail=%d race=%d panic=%d) [%s]\n",
			icon, f.Repo, f.Package, f.Test, res.passed, res.failed, res.races, res.panics,
			time.Since(start).Round(time.Millisecond))
	}

	return summaries, findings, nil
}

func runSingleTest(ctx context.Context, repoDir, repoName, commit, pkg, testName string, count int) pkgResult {
	rootTest := strings.SplitN(testName, "/", 2)[0]
	opts := Options{
		Race:    true,
		Shuffle: true,
		Count:   count,
		Timeout: 3 * time.Minute,
	}
	res := runPackageTestsWithRun(ctx, repoDir, repoName, commit, pkg, "^"+rootTest+"$", opts)
	if res.skippedCGo {
		opts.Race = false
		res = runPackageTestsWithRun(ctx, repoDir, repoName, commit, pkg, "^"+rootTest+"$", opts)
	}
	return res
}

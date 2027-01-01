package leakhunt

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

func Run(ctx context.Context, repos []string, pkgFilter, buildTags string, timeout time.Duration) []report.Finding {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	var findings []report.Finding

	for _, repoPath := range repos {
		absPath, err := filepath.Abs(repoPath)
		if err != nil {
			absPath = repoPath
		}
		modPath := readModulePath(absPath)
		if modPath == "" {
			continue
		}
		repoName := filepath.Base(absPath)
		commit := gitShortCommit(absPath)
		fmt.Printf("🩸 [LEAK-HUNT] Injecting stdlib stack leak detector into %s (%s) @ %s...\n", repoName, modPath, commit)

		pkgs := listTestableDirs(absPath, pkgFilter)
		for _, dir := range pkgs {
			relDir, _ := filepath.Rel(absPath, dir)
			relPkg := "./" + filepath.ToSlash(relDir)
			pkgName := readPackageName(dir)
			if pkgName == "" || hasTestMain(dir) {
				continue
			}

			injFile := filepath.Join(dir, "apocalypse_goleak_test.go")
			code := fmt.Sprintf(`package %s

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		deadline := time.Now().Add(500 * time.Millisecond)
		var leaked []string
		for {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			blocks := strings.Split(string(buf[:n]), "\n\n")
			leaked = nil
			for _, b := range blocks {
				if !strings.Contains(b, %q) {
					continue
				}
				if strings.Contains(b, "TestMain") || strings.Contains(b, "testing.") || strings.Contains(b, "init.") {
					continue
				}
				leaked = append(leaked, b)
			}
			if len(leaked) == 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if len(leaked) > 0 {
			fmt.Fprintf(os.Stderr, "\nAPOCALYPSE_GOROUTINE_LEAK: %%d orphan goroutine(s) survived:\n%%s\n", len(leaked), strings.Join(leaked, "\n\n"))
			os.Exit(2)
		}
	}
	os.Exit(code)
}
`, pkgName, modPath)
			if err := os.WriteFile(injFile, []byte(code), 0644); err != nil {
				continue
			}

			start := time.Now()
			args := []string{"test"}
			if buildTags != "" {
				args = append(args, "-tags", buildTags)
			}
			args = append(args, "-count=1", "-timeout="+timeout.String(), relPkg)

			cmd := exec.CommandContext(ctx, "go", args...)
			cmd.Dir = absPath
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")

			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			err := cmd.Run()
			_ = os.Remove(injFile)

			output := out.String()
			if strings.Contains(output, "APOCALYPSE_GOROUTINE_LEAK:") {
				fmt.Printf("   🚨 [%s] %s LEAK DETECTED [%s]\n", repoName, relPkg, time.Since(start).Round(time.Millisecond))
				findings = append(findings, report.Finding{
					Kind:       report.KindGoroutineLeak,
					Repo:       repoName,
					Commit:     commit,
					Package:    relPkg,
					Test:       "TestMain(runtime.Stack)",
					Summary:    fmt.Sprintf("Orphan goroutines survived test suite in %s", relPkg),
					StackTrace: trimLeak(output),
				})
			} else if err == nil {
				fmt.Printf("   ✅ [%s] %s zero leaks [%s]\n", repoName, relPkg, time.Since(start).Round(time.Millisecond))
			}
		}
	}
	return findings
}

func readModulePath(repoDir string) string {
	raw, err := os.ReadFile(filepath.Join(repoDir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1]
			}
		}
	}
	return ""
}

func listTestableDirs(repoDir, filter string) []string {
	var dirs []string
	_ = filepath.WalkDir(repoDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		name := d.Name()
		if name == ".git" || name == "vendor" || name == "testdata" || strings.HasSuffix(name, "fakes") {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(repoDir, path)
		relSlash := filepath.ToSlash(rel)
		if filter != "" && !strings.Contains(relSlash, filter) {
			return nil
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), "_test.go") {
				dirs = append(dirs, path)
				break
			}
		}
		return nil
	})
	return dirs
}

func readPackageName(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "package ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					return fields[1]
				}
			}
		}
	}
	return ""
}

func hasTestMain(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err == nil && strings.Contains(string(raw), "func TestMain(") {
			return true
		}
	}
	return false
}

func trimLeak(s string) string {
	idx := strings.Index(s, "APOCALYPSE_GOROUTINE_LEAK:")
	if idx != -1 {
		s = s[idx:]
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 70 {
		lines = lines[:70]
		lines = append(lines, "... (truncated)")
	}
	return strings.Join(lines, "\n")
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

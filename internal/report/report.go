package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type FindingKind string

const (
	KindDataRace           FindingKind = "DATA_RACE"
	KindPanic              FindingKind = "PANIC"
	KindTestFail           FindingKind = "TEST_FAIL"
	KindGoroutineLeak      FindingKind = "GOROUTINE_LEAK"
	KindLinearizability    FindingKind = "LINEARIZABILITY"
	KindTenantIsolation    FindingKind = "TENANT_ISOLATION_BREACH"
	KindZombiePermission   FindingKind = "ZOMBIE_PERMISSION"
	KindDDoSAmplification  FindingKind = "DDOS_AMPLIFICATION"
	KindSSRFEscape         FindingKind = "SSRF_SANDBOX_ESCAPE"
	KindSFUStateCorruption FindingKind = "SFU_STATE_CORRUPTION"
	KindPhantomGhost       FindingKind = "PHANTOM_GHOST_STATE"
	KindAuthBypass         FindingKind = "AUTH_JWT_BYPASS"
	KindCrossNodeSplit     FindingKind = "CROSS_NODE_SPLIT_BRAIN"
	KindMemoryLeak         FindingKind = "HEAP_MEMORY_LEAK"
	KindNativeCodecCrash   FindingKind = "NATIVE_CODEC_CRASH"
	KindSocketFDLeak       FindingKind = "SOCKET_FD_LEAK"
)

type Finding struct {
	Kind       FindingKind `json:"kind"`
	Repo       string      `json:"repo"`
	Commit     string      `json:"commit"`
	Package    string      `json:"package"`
	Test       string      `json:"test,omitempty"`
	Summary    string      `json:"summary"`
	StackTrace string      `json:"stack_trace"`
}

type RepoSummary struct {
	Name            string        `json:"name"`
	Path            string        `json:"path"`
	Commit          string        `json:"commit"`
	PackagesTested  int           `json:"packages_tested"`
	PackagesSkipped int           `json:"packages_skipped"`
	Passed          int           `json:"passed"`
	Failed          int           `json:"failed"`
	Races           int           `json:"races"`
	Panics          int           `json:"panics"`
	Duration        time.Duration `json:"duration"`
}

type ClusterSummary struct {
	Enabled           bool   `json:"enabled"`
	Seed              uint64 `json:"seed"`
	Waves             int    `json:"waves"`
	CallsPerWave      int    `json:"calls_per_wave"`
	InvitesSent       int64  `json:"invites_sent"`
	Responses2xx      int64  `json:"responses_2xx"`
	CancelsSent       int64  `json:"cancels_sent"`
	ByesSent          int64  `json:"byes_sent"`
	RtpPacketsSent    int64  `json:"rtp_packets_sent"`
	BaselineGoroutine int    `json:"baseline_goroutines"`
	FinalGoroutine    int    `json:"final_goroutines"`
	Linearizable      bool   `json:"linearizable"`
	LinearizedOps     int    `json:"linearized_ops"`
}

type AuditReport struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Mode        string          `json:"mode"`
	RaceEnabled bool            `json:"race_enabled"`
	Shuffle     bool            `json:"shuffle"`
	Repos       []RepoSummary   `json:"repos,omitempty"`
	Cluster     *ClusterSummary `json:"cluster,omitempty"`
	Findings    []Finding       `json:"findings"`
}

func (r *AuditReport) Save(mdPath, jsonPath string) error {
	if jsonPath != "" {
		raw, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(jsonPath, raw, 0644); err != nil {
			return err
		}
	}
	if mdPath != "" {
		if err := os.WriteFile(mdPath, []byte(r.RenderMarkdown()), 0644); err != nil {
			return err
		}
	}
	return nil
}

func (r *AuditReport) RenderMarkdown() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# LK-Apocalypse Forensics Report\n\n")
	fmt.Fprintf(&sb, "- **Generated:** %s\n", r.GeneratedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&sb, "- **Mode:** `%s` | **Race Detector:** `%v` | **Test Shuffle:** `%v`\n", r.Mode, r.RaceEnabled, r.Shuffle)
	fmt.Fprintf(&sb, "- **Total Critical Findings:** **%d**\n\n", len(r.Findings))

	if len(r.Repos) > 0 {
		fmt.Fprintf(&sb, "## Repository Matrix\n\n")
		fmt.Fprintf(&sb, "| Repo | Commit | Packages | Skipped (CGo) | Passed | Failed | Data Races | Panics | Duration |\n")
		fmt.Fprintf(&sb, "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, repo := range r.Repos {
			fmt.Fprintf(&sb, "| `%s` | `%s` | %d | %d | %d | %d | **%d** | **%d** | %s |\n",
				repo.Name, repo.Commit, repo.PackagesTested, repo.PackagesSkipped,
				repo.Passed, repo.Failed, repo.Races, repo.Panics, repo.Duration.Round(time.Millisecond))
		}
		fmt.Fprintf(&sb, "\n")
	}

	if r.Cluster != nil && r.Cluster.Enabled {
		fmt.Fprintf(&sb, "## Cluster Chaos & Linearizability\n\n")
		fmt.Fprintf(&sb, "- **Seed:** `%d` | **Waves:** %d x %d calls\n", r.Cluster.Seed, r.Cluster.Waves, r.Cluster.CallsPerWave)
		fmt.Fprintf(&sb, "- **SIP/RTP Traffic:** INVITE=%d, 2xx=%d, CANCEL=%d, BYE=%d, RTP=%d\n",
			r.Cluster.InvitesSent, r.Cluster.Responses2xx, r.Cluster.CancelsSent, r.Cluster.ByesSent, r.Cluster.RtpPacketsSent)
		fmt.Fprintf(&sb, "- **Goroutines:** baseline=%d -> final=%d (delta=%+d)\n",
			r.Cluster.BaselineGoroutine, r.Cluster.FinalGoroutine, r.Cluster.FinalGoroutine-r.Cluster.BaselineGoroutine)
		fmt.Fprintf(&sb, "- **Porcupine Linearizability:** `%v` (%d ops)\n\n", r.Cluster.Linearizable, r.Cluster.LinearizedOps)
	}

	if len(r.Findings) == 0 {
		fmt.Fprintf(&sb, "## Findings\n\nNo data races, panics, or test failures detected.\n")
		return sb.String()
	}

	fmt.Fprintf(&sb, "## Detailed Findings (%d)\n\n", len(r.Findings))
	for i, f := range r.Findings {
		fmt.Fprintf(&sb, "### %d. [%s] `%s` (%s)\n\n", i+1, f.Kind, f.Package, f.Repo)
		if f.Test != "" {
			fmt.Fprintf(&sb, "- **Test:** `%s`\n", f.Test)
		}
		fmt.Fprintf(&sb, "- **Commit:** `%s`\n", f.Commit)
		fmt.Fprintf(&sb, "- **Summary:** %s\n\n", f.Summary)
		if f.StackTrace != "" {
			fmt.Fprintf(&sb, "```text\n%s\n```\n\n", strings.TrimSpace(f.StackTrace))
		}
	}
	return sb.String()
}

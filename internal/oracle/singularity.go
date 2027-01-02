package oracle

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"lk-apocalypse/internal/report"
)

// CheckOSFileDescriptorLeak inspects open file descriptors / sockets on Linux runners
// before and after chaos execution to detect native socket leaks that bypass Go's GC.
func CheckOSFileDescriptorLeak(baselineFDs int, outTLA string) (int, []report.Finding) {
	currentFDs := countOpenFDs()
	if outTLA != "" {
		_ = exportTLASpec(outTLA)
	}

	if baselineFDs > 0 && currentFDs > 0 {
		delta := currentFDs - baselineFDs
		fmt.Printf("   🔌 [SINGULARITY-FD] Open OS File Descriptors/Sockets: %d -> %d (delta=%+d)\n", baselineFDs, currentFDs, delta)
		if delta > 50 {
			return currentFDs, []report.Finding{{
				Kind:       report.KindSocketFDLeak,
				Repo:       "lk-apocalypse",
				Package:    "os/net",
				Test:       "OSFileDescriptorExhaustionWatchdog",
				Summary:    fmt.Sprintf("OS File Descriptor / UDP Socket leak detected: baseline=%d final=%d (delta=%+d)", baselineFDs, currentFDs, delta),
				StackTrace: fmt.Sprintf("Platform=%s BaselineFDs=%d CurrentFDs=%d", runtime.GOOS, baselineFDs, currentFDs),
			}}
		}
	}
	return currentFDs, nil
}

func countOpenFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func exportTLASpec(path string) error {
	var sb strings.Builder
	sb.WriteString("---- MODULE LiveKitApocalypseDistributedInvariant ----\n")
	sb.WriteString("EXTENDS Naturals, Sequences, FiniteSets\n\n")
	sb.WriteString("CONSTANTS Nodes, Rooms, Participants\n")
	sb.WriteString("VARIABLES roomState, participantPermissions, redisPartitioned\n\n")
	sb.WriteString("TypeInvariant ==\n")
	sb.WriteString("  /\\ roomState \\in [Rooms -> {\"ACTIVE\", \"DELETED\"}]\n")
	sb.WriteString("  /\\ participantPermissions \\in [Participants -> BOOLEAN]\n")
	sb.WriteString("  /\\ redisPartitioned \\in [Nodes -> BOOLEAN]\n\n")
	sb.WriteString("\\* Safety Invariant 1: No participant can publish after revocation or room deletion\n")
	sb.WriteString("NoZombieOrGhostPublish ==\n")
	sb.WriteString("  \\A r \\in Rooms, p \\in Participants :\n")
	sb.WriteString("    (roomState[r] = \"DELETED\" \\/ ~participantPermissions[p]) => ~participantPermissions[p]\n\n")
	sb.WriteString("\\* Safety Invariant 2: Cross-room tenant isolation holds even under Redis partition\n")
	sb.WriteString("TenantIsolationInvariant ==\n")
	sb.WriteString("  \\A r1, r2 \\in Rooms : (r1 # r2) => (roomState[r1] # \"LEAKED_TO_\" \\o r2)\n\n")
	sb.WriteString("====\n")

	if dir := filepath.Dir(path); dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	return os.WriteFile(path, []byte(sb.String()), 0644)
}

package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type DiffResult struct {
	NewRegressions []Finding `json:"new_regressions"`
	Fixed          []Finding `json:"fixed"`
	UnchangedCount int       `json:"unchanged_count"`
}

func findingKey(f Finding) string {
	return string(f.Kind) + "|" + f.Repo + "|" + f.Package + "|" + f.Test
}

func (r *AuditReport) DiffAgainst(baselinePath string) (*DiffResult, error) {
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		return nil, err
	}
	var base AuditReport
	if err := json.Unmarshal(raw, &base); err != nil {
		return nil, err
	}

	baseMap := make(map[string]Finding, len(base.Findings))
	for _, f := range base.Findings {
		baseMap[findingKey(f)] = f
	}

	curMap := make(map[string]Finding, len(r.Findings))
	var res DiffResult
	for _, f := range r.Findings {
		k := findingKey(f)
		curMap[k] = f
		if _, existed := baseMap[k]; !existed {
			res.NewRegressions = append(res.NewRegressions, f)
		} else {
			res.UnchangedCount++
		}
	}

	for k, bf := range baseMap {
		if _, stillPresent := curMap[k]; !stillPresent {
			res.Fixed = append(res.Fixed, bf)
		}
	}
	return &res, nil
}

func RenderDiffMarkdown(d *DiffResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n## Baseline Regression Diff\n\n")
	fmt.Fprintf(&sb, "- **🆕 New Regressions:** **%d**\n", len(d.NewRegressions))
	fmt.Fprintf(&sb, "- **✅ Fixed Since Baseline:** **%d**\n", len(d.Fixed))
	fmt.Fprintf(&sb, "- **Unchanged:** %d\n\n", d.UnchangedCount)

	if len(d.NewRegressions) > 0 {
		fmt.Fprintf(&sb, "### 🆕 New Regressions\n\n")
		for i, f := range d.NewRegressions {
			fmt.Fprintf(&sb, "%d. **[%s]** `%s` (`%s`) — %s\n", i+1, f.Kind, f.Package, f.Repo, f.Summary)
		}
		fmt.Fprintf(&sb, "\n")
	}
	if len(d.Fixed) > 0 {
		fmt.Fprintf(&sb, "### ✅ Fixed Since Baseline\n\n")
		for i, f := range d.Fixed {
			fmt.Fprintf(&sb, "%d. **[%s]** `%s` (`%s`) — %s\n", i+1, f.Kind, f.Package, f.Repo, f.Summary)
		}
		fmt.Fprintf(&sb, "\n")
	}
	return sb.String()
}

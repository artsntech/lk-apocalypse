package report

import (
	"fmt"
	"html"
	"os"
	"strings"
	"time"
)

func (r *AuditReport) SaveHTML(htmlPath string) error {
	if htmlPath == "" {
		return nil
	}
	return os.WriteFile(htmlPath, []byte(r.RenderHTML()), 0644)
}

func (r *AuditReport) RenderHTML() string {
	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LK-Apocalypse Forensics Dashboard</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: #0d1117; color: #c9d1d9; margin: 24px; }
  h1, h2 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 6px; }
  .meta { background: #161b22; padding: 12px 16px; border: 1px solid #30363d; border-radius: 6px; margin-bottom: 20px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 24px; background: #161b22; }
  th, td { border: 1px solid #30363d; padding: 8px 12px; text-align: left; }
  th { background: #21262d; color: #f0f6fc; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-weight: bold; font-size: 12px; }
  .DATA_RACE, .PANIC, .GOROUTINE_LEAK, .LINEARIZABILITY { background: #da3633; color: #fff; }
  .TEST_FAIL, .FUZZ_CRASH { background: #d29922; color: #0d1117; }
  .GO_VET, .AST_TIME_AFTER_LOOP, .AST_TICKER_LEAK, .AST_HTTP_BODY_LEAK, .AST_DEADLOCK_RETURN { background: #388bfd; color: #fff; }
  .finding { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 14px; margin-bottom: 16px; }
  pre { background: #010409; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; color: #e6edf3; border: 1px solid #30363d; }
  input, select { background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; padding: 6px 10px; border-radius: 6px; margin-right: 8px; }
</style>
</head>
<body>
<h1>🔥 LK-Apocalypse Forensics Dashboard</h1>
<div class="meta">
  <strong>Generated:</strong> ` + html.EscapeString(r.GeneratedAt.UTC().Format(time.RFC3339)) + ` |
  <strong>Mode:</strong> <code>` + html.EscapeString(r.Mode) + `</code> |
  <strong>Race Detector:</strong> <code>` + fmt.Sprintf("%v", r.RaceEnabled) + `</code> |
  <strong>Shuffle:</strong> <code>` + fmt.Sprintf("%v", r.Shuffle) + `</code> |
  <strong>Total Findings:</strong> <strong>` + fmt.Sprintf("%d", len(r.Findings)) + `</strong>
</div>
`)

	if len(r.Repos) > 0 {
		sb.WriteString(`<h2>Repository Matrix</h2><table><thead><tr>
<th>Repo</th><th>Commit</th><th>Packages</th><th>Skipped (CGo)</th><th>Passed</th><th>Failed</th><th>Data Races</th><th>Panics</th><th>Duration</th>
</tr></thead><tbody>`)
		for _, repo := range r.Repos {
			fmt.Fprintf(&sb, "<tr><td><code>%s</code></td><td><code>%s</code></td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td><strong>%d</strong></td><td><strong>%d</strong></td><td>%s</td></tr>",
				html.EscapeString(repo.Name), html.EscapeString(repo.Commit),
				repo.PackagesTested, repo.PackagesSkipped, repo.Passed, repo.Failed, repo.Races, repo.Panics,
				repo.Duration.Round(time.Millisecond))
		}
		sb.WriteString(`</tbody></table>`)
	}

	sb.WriteString(`<h2>Findings (` + fmt.Sprintf("%d", len(r.Findings)) + `)</h2>
<div style="margin-bottom:14px;">
  <input id="q" type="text" placeholder="Filter by package, test, or repo..." oninput="filterFindings()">
  <select id="kind" onchange="filterFindings()">
    <option value="">All Severities</option>
    <option value="DATA_RACE">DATA_RACE</option>
    <option value="PANIC">PANIC</option>
    <option value="GOROUTINE_LEAK">GOROUTINE_LEAK</option>
    <option value="TEST_FAIL">TEST_FAIL</option>
  </select>
</div>
<div id="findings">`)

	for i, f := range r.Findings {
		fmt.Fprintf(&sb, `<div class="finding" data-kind="%s" data-text="%s">
  <div><strong>#%d</strong> <span class="badge %s">%s</span> <code>%s</code> (<strong>%s</strong> @ <code>%s</code>)</div>`,
			html.EscapeString(string(f.Kind)),
			html.EscapeString(strings.ToLower(f.Repo+" "+f.Package+" "+f.Test+" "+f.Summary)),
			i+1,
			html.EscapeString(string(f.Kind)),
			html.EscapeString(string(f.Kind)),
			html.EscapeString(f.Package),
			html.EscapeString(f.Repo),
			html.EscapeString(f.Commit),
		)
		if f.Test != "" {
			fmt.Fprintf(&sb, `<div><strong>Test:</strong> <code>%s</code></div>`, html.EscapeString(f.Test))
		}
		fmt.Fprintf(&sb, `<div><strong>Summary:</strong> %s</div>`, html.EscapeString(f.Summary))
		if f.StackTrace != "" {
			fmt.Fprintf(&sb, `<pre>%s</pre>`, html.EscapeString(strings.TrimSpace(f.StackTrace)))
		}
		sb.WriteString(`</div>`)
	}

	sb.WriteString(`</div>
<script>
function filterFindings() {
  const q = document.getElementById('q').value.toLowerCase();
  const k = document.getElementById('kind').value;
  for (const el of document.querySelectorAll('.finding')) {
    const matchKind = !k || el.dataset.kind === k;
    const matchText = !q || el.dataset.text.includes(q);
    el.style.display = (matchKind && matchText) ? '' : 'none';
  }
}
</script>
</body></html>`)
	return sb.String()
}

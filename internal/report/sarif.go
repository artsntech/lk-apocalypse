package report

import (
	"encoding/json"
	"os"
	"strings"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// SaveSARIF exports findings in OASIS SARIF v2.1.0 format for GitHub Code Scanning and IDE viewers.
func (r *AuditReport) SaveSARIF(path string) error {
	if path == "" {
		return nil
	}
	var results []sarifResult
	for _, f := range r.Findings {
		level := "warning"
		switch f.Kind {
		case KindDataRace, KindPanic, KindTenantIsolation, KindSSRFEscape, KindAuthBypass, KindCrossNodeSplit, KindNativeCodecCrash:
			level = "error"
		}
		uri := f.Package
		if f.Repo != "" && !strings.HasPrefix(uri, "http") && !strings.HasPrefix(uri, "ws") {
			uri = f.Repo + "/" + strings.TrimPrefix(uri, "./")
		}
		results = append(results, sarifResult{
			RuleID:  string(f.Kind),
			Level:   level,
			Message: sarifMessage{Text: f.Summary},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			}},
		})
	}

	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://schemastore.org",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "lk-apocalypse",
					Version:        "2.0.0-singularity",
					InformationURI: "https://github.com",
				},
			},
			Results: results,
		}},
	}

	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0644)
}

package config

import (
	"fmt"
	"os"
	"strings"
)

type TargetProfile struct {
	Name         string   `json:"name"`
	Driver       string   `json:"driver"` // "livekit" or "generic-go"
	Repos        []string `json:"repos"`
	HTTPURL      string   `json:"http_url"`
	SecondaryURL string   `json:"secondary_url"`
	WSURL        string   `json:"ws_url"`
	UDPTargets   []string `json:"udp_targets"`
	PprofURL     string   `json:"pprof_url"`
	WebhookPaths []string `json:"webhook_paths"`
	APIKey       string   `json:"api_key"`
	APISecret    string   `json:"api_secret"`
}

func DefaultLiveKitProfile() TargetProfile {
	return TargetProfile{
		Name:         "livekit-ecosystem",
		Driver:       "livekit",
		Repos:        []string{"../livekit", "../sip", "../ingress", "../egress", "../protocol", "../agents", "../agents-js"},
		HTTPURL:      "http://127.0.0.1:7880",
		SecondaryURL: "http://127.0.0.1:7890",
		WSURL:        "ws://127.0.0.1:7880",
		UDPTargets:   []string{"127.0.0.1:5060", "127.0.0.1:7882"},
		PprofURL:     "http://localhost:6060/debug/pprof/goroutine?debug=1",
		APIKey:       "devkey",
		APISecret:    "secret",
	}
}

// LoadProfile parses a lightweight key=value / YAML-style target config file
// without adding external dependencies.
func LoadProfile(path string) (TargetProfile, error) {
	prof := DefaultLiveKitProfile()
	if path == "" {
		return prof, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return prof, fmt.Errorf("read target config %s: %w", path, err)
	}

	prof.Repos = nil
	prof.UDPTargets = nil
	prof.WebhookPaths = nil

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)

		switch k {
		case "name":
			prof.Name = v
		case "driver":
			prof.Driver = v
		case "repos":
			for _, r := range strings.Split(v, ",") {
				if t := strings.TrimSpace(r); t != "" {
					prof.Repos = append(prof.Repos, t)
				}
			}
		case "http_url":
			prof.HTTPURL = v
		case "secondary_url":
			prof.SecondaryURL = v
		case "ws_url":
			prof.WSURL = v
		case "udp_targets":
			for _, u := range strings.Split(v, ",") {
				if t := strings.TrimSpace(u); t != "" {
					prof.UDPTargets = append(prof.UDPTargets, t)
				}
			}
		case "pprof_url":
			prof.PprofURL = v
		case "webhook_paths":
			for _, w := range strings.Split(v, ",") {
				if t := strings.TrimSpace(w); t != "" {
					prof.WebhookPaths = append(prof.WebhookPaths, t)
				}
			}
		case "api_key":
			prof.APIKey = v
		case "api_secret":
			prof.APISecret = v
		}
	}
	return prof, nil
}

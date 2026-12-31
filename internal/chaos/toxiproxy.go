package chaos

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"time"
)

type ProxySpec struct {
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"`
	Enabled  bool   `json:"enabled"`
}

type ToxicSpec struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Stream     string         `json:"stream"`
	Toxicity   float32        `json:"toxicity"`
	Attributes map[string]any `json:"attributes"`
}

type FaultEvent struct {
	Wave        int
	TargetProxy string
	FaultType   string
	Duration    time.Duration
}

type ToxiproxyController struct {
	apiURL  string
	client  *http.Client
	rng     *rand.Rand
	History []FaultEvent
}

func NewToxiproxyController(apiURL string, seed uint64) *ToxiproxyController {
	return &ToxiproxyController{
		apiURL: apiURL,
		client: &http.Client{Timeout: 2 * time.Second},
		rng:    rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
	}
}

func (tc *ToxiproxyController) Available() bool {
	resp, err := tc.client.Get(tc.apiURL + "/version")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (tc *ToxiproxyController) SetupClusterProxies() error {
	proxies := []ProxySpec{
		{Name: "lk-node1-redis", Listen: "127.0.0.1:16379", Upstream: "127.0.0.1:6379", Enabled: true},
		{Name: "lk-node2-redis", Listen: "127.0.0.1:16380", Upstream: "127.0.0.1:6379", Enabled: true},
		{Name: "lk-sip-redis", Listen: "127.0.0.1:16381", Upstream: "127.0.0.1:6379", Enabled: true},
	}

	for _, p := range proxies {
		req, _ := http.NewRequest(http.MethodDelete, tc.apiURL+"/proxies/"+p.Name, nil)
		if resp, err := tc.client.Do(req); err == nil {
			_ = resp.Body.Close()
		}

		body, _ := json.Marshal(p)
		resp, err := tc.client.Post(tc.apiURL+"/proxies", "application/json", bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("create proxy %s: %w", p.Name, err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("create proxy %s HTTP %d: %s", p.Name, resp.StatusCode, string(respBody))
		}
	}
	return nil
}

func (tc *ToxiproxyController) InjectDeterministicFault(wave int) FaultEvent {
	targets := []string{"lk-node1-redis", "lk-node2-redis", "lk-sip-redis"}
	target := targets[tc.rng.IntN(len(targets))]
	faultKind := tc.rng.IntN(4)
	duration := time.Duration(800+tc.rng.IntN(2200)) * time.Millisecond

	var toxic ToxicSpec
	switch faultKind {
	case 0:
		toxic = ToxicSpec{
			Name:       "dst_blackhole",
			Type:       "timeout",
			Stream:     "downstream",
			Toxicity:   1.0,
			Attributes: map[string]any{"timeout": 0},
		}
	case 1:
		toxic = ToxicSpec{
			Name:       "dst_asymmetric_lag",
			Type:       "latency",
			Stream:     "downstream",
			Toxicity:   1.0,
			Attributes: map[string]any{"latency": 650, "jitter": 250},
		}
	case 2:
		toxic = ToxicSpec{
			Name:       "dst_tcp_reset",
			Type:       "reset_peer",
			Stream:     "downstream",
			Toxicity:   0.65,
			Attributes: map[string]any{"timeout": 50},
		}
	case 3:
		toxic = ToxicSpec{
			Name:       "dst_resp_slicer",
			Type:       "slicer",
			Stream:     "downstream",
			Toxicity:   1.0,
			Attributes: map[string]any{"average_size": 4, "size_variation": 2, "delay": 8000},
		}
	}

	ev := FaultEvent{
		Wave:        wave,
		TargetProxy: target,
		FaultType:   toxic.Name,
		Duration:    duration,
	}
	tc.History = append(tc.History, ev)

	body, _ := json.Marshal(toxic)
	if resp, err := tc.client.Post(tc.apiURL+"/proxies/"+target+"/toxics", "application/json", bytes.NewReader(body)); err == nil {
		_ = resp.Body.Close()
	}

	time.Sleep(duration)

	req, _ := http.NewRequest(http.MethodDelete, tc.apiURL+"/proxies/"+target+"/toxics/"+toxic.Name, nil)
	if resp, err := tc.client.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	return ev
}

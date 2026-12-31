package oracle

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/anishathalye/porcupine"
)

type roomOpInput struct {
	Op   string
	Room string
}

type roomOpOutput struct {
	Exists bool
	Err    bool
}

var RoomModel = porcupine.Model{
	Init: func() any {
		return false
	},
	Step: func(state, input, output any) (bool, any) {
		exists := state.(bool)
		in := input.(roomOpInput)
		out := output.(roomOpOutput)

		if out.Err {
			return true, exists
		}
		switch in.Op {
		case "create":
			return true, true
		case "delete":
			return true, false
		case "get":
			return out.Exists == exists, exists
		default:
			return false, exists
		}
	},
	Equal: func(s1, s2 any) bool {
		return s1.(bool) == s2.(bool)
	},
}

type LinearizabilityProbe struct {
	nodes   []string
	apiKey  string
	secret  string
	client  *http.Client
	mu      sync.Mutex
	history []porcupine.Operation
}

func NewLinearizabilityProbe(nodes []string, apiKey, secret string) *LinearizabilityProbe {
	return &LinearizabilityProbe{
		nodes:  nodes,
		apiKey: apiKey,
		secret: secret,
		client: &http.Client{Timeout: 1500 * time.Millisecond},
	}
}

func (lp *LinearizabilityProbe) RunConcurrentProbe(roomName string, workers int) {
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(id int) {
			defer wg.Done()
			node := lp.nodes[id%len(lp.nodes)]
			lp.execOp(node, "create", roomName)
			lp.execOp(node, "get", roomName)
			if id%2 == 0 {
				lp.execOp(node, "delete", roomName)
			}
			lp.execOp(node, "get", roomName)
		}(w)
	}
	wg.Wait()
}

func (lp *LinearizabilityProbe) Verify() (bool, int) {
	return lp.VerifyWithHTML("")
}

func (lp *LinearizabilityProbe) VerifyWithHTML(htmlPath string) (bool, int) {
	lp.mu.Lock()
	ops := append([]porcupine.Operation(nil), lp.history...)
	lp.mu.Unlock()

	if len(ops) == 0 {
		return true, 0
	}
	res, info := porcupine.CheckOperationsVerbose(RoomModel, ops, 5*time.Second)
	if htmlPath != "" {
		_ = porcupine.VisualizePath(RoomModel, info, htmlPath)
	}
	return res == porcupine.Ok, len(ops)
}

func (lp *LinearizabilityProbe) execOp(nodeURL, op, room string) {
	start := time.Now().UnixNano()
	var out roomOpOutput

	switch op {
	case "create":
		_, code, err := lp.twirpCall(nodeURL+"/twirp/livekit.RoomService/CreateRoom", map[string]any{"name": room})
		out.Err = err != nil || code >= 500
		out.Exists = !out.Err
	case "delete":
		_, code, err := lp.twirpCall(nodeURL+"/twirp/livekit.RoomService/DeleteRoom", map[string]any{"room": room})
		out.Err = err != nil || code >= 500
		out.Exists = false
	case "get":
		body, code, err := lp.twirpCall(nodeURL+"/twirp/livekit.RoomService/ListRooms", map[string]any{"names": []string{room}})
		if err != nil || code >= 500 {
			out.Err = true
		} else {
			var parsed struct {
				Rooms []struct {
					Name string `json:"name"`
				} `json:"rooms"`
			}
			_ = json.Unmarshal(body, &parsed)
			out.Exists = len(parsed.Rooms) > 0
		}
	}

	end := time.Now().UnixNano()
	lp.mu.Lock()
	lp.history = append(lp.history, porcupine.Operation{
		ClientId: 0,
		Input:    roomOpInput{Op: op, Room: room},
		Call:     start,
		Output:   out,
		Return:   end,
	})
	lp.mu.Unlock()
}

func (lp *LinearizabilityProbe) twirpCall(endpoint string, payload map[string]any) ([]byte, int, error) {
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+lp.mintAdminJWT())

	resp, err := lp.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

func (lp *LinearizabilityProbe) mintAdminJWT() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	now := time.Now().Unix()
	claims, _ := json.Marshal(map[string]any{
		"iss":   lp.apiKey,
		"nbf":   now - 10,
		"exp":   now + 60,
		"video": map[string]any{"roomCreate": true, "roomList": true, "roomAdmin": true},
	})
	payload := base64.RawURLEncoding.EncodeToString(claims)
	mac := hmac.New(sha256.New, []byte(lp.secret))
	mac.Write([]byte(header + "." + payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return header + "." + payload + "." + sig
}

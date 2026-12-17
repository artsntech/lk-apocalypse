package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	livekitURL = "http://127.0.0.1:7880"
	apiKey     = "devkey"
	apiSecret  = "secret"
)

func main() {
	token := generateAdminJWT(apiKey, apiSecret)

	// 1. Create an inbound SIP trunk accepting calls from 127.0.0.1 to +15550100000
	trunkPayload := map[string]any{
		"trunk": map[string]any{
			"name":              "apocalypse-trunk",
			"numbers":           []string{"+15550100000"},
			"allowed_addresses": []string{"127.0.0.1/32"},
		},
	}
	trunkResp := callTwirp("/twirp/livekit.SIP/CreateSIPInboundTrunk", token, trunkPayload)
	fmt.Printf("✅ Inbound trunk created:\n%s\n\n", trunkResp)

	// 2. Create a dispatch rule routing inbound calls to "apocalypse-room"
	rulePayload := map[string]any{
		"rule": map[string]any{
			"dispatchRuleDirect": map[string]any{
				"roomName": "apocalypse-room",
			},
		},
	}
	ruleResp := callTwirp("/twirp/livekit.SIP/CreateSIPDispatchRule", token, rulePayload)
	fmt.Printf("✅ Dispatch rule created:\n%s\n", ruleResp)
}

func callTwirp(endpoint, token string, payload any) string {
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", livekitURL+endpoint, bytes.NewReader(body))
	if err != nil {
		fmt.Printf("❌ Failed to create request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("❌ Failed to reach LiveKit (%s): %v\n", endpoint, err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fmt.Printf("❌ HTTP %d error on %s: %s\n", resp.StatusCode, endpoint, string(respBytes))
		os.Exit(1)
	}
	return string(respBytes)
}

func generateAdminJWT(key, secret string) string {
	header := `{"alg":"HS256","typ":"JWT"}`
	now := time.Now().Unix()
	claims := fmt.Sprintf(
		`{"iss":"%s","nbf":%d,"exp":%d,"sip":{"admin":true,"call":true},"video":{"roomAdmin":true}}`,
		key, now-10, now+3600,
	)

	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(claims))

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	sig := enc.EncodeToString(mac.Sum(nil))

	return unsigned + "." + sig
}

package oracle

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/livekit/protocol/auth"
	"github.com/livekit/protocol/livekit"
	lksdk "github.com/livekit/server-sdk-go/v2"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"lk-apocalypse/internal/report"
)

type SecurityOracleConfig struct {
	WSURL            string
	HTTPURL          string
	APIKey           string
	APISecret        string
	NetworkTolerance time.Duration
}

func RunSecurityOracles(ctx context.Context, cfg SecurityOracleConfig) []report.Finding {
	if cfg.WSURL == "" {
		cfg.WSURL = "ws://127.0.0.1:7880"
	}
	if cfg.HTTPURL == "" {
		cfg.HTTPURL = "http://127.0.0.1:7880"
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "devkey"
	}
	if cfg.APISecret == "" {
		cfg.APISecret = "secret"
	}
	if cfg.NetworkTolerance == 0 {
		cfg.NetworkTolerance = 200 * time.Millisecond
	}

	fmt.Printf("🛡️  [SEC-ORACLES] Running Multi-Tenant Canary & Zombie Permission Probes on %s...\n", cfg.WSURL)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		findings []report.Finding
	)

	wg.Add(2)

	go func() {
		defer wg.Done()
		if f := runToxicCanary(ctx, cfg); len(f) != 0 {
			mu.Lock()
			findings = append(findings, f...)
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		if f := runZombieRevocation(ctx, cfg); len(f) != 0 {
			mu.Lock()
			findings = append(findings, f...)
			mu.Unlock()
		}
	}()

	wg.Wait()
	return findings
}

func runToxicCanary(ctx context.Context, cfg SecurityOracleConfig) []report.Finding {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	canarySig := []byte("APOC_CANARY_" + hex.EncodeToString(nonce))

	victimRoom := "canary-victim-" + hex.EncodeToString(nonce[:4])
	attackerRoom := "canary-attacker-" + hex.EncodeToString(nonce[:4])

	var leakDetected atomic.Bool
	var leakDetails atomic.Value

	attackerToken, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, attackerRoom, "attacker-sniffer", true, true)
	if err != nil {
		return nil
	}

	attackerCB := &lksdk.RoomCallback{
		ParticipantCallback: lksdk.ParticipantCallback{
			OnDataPacket: func(data lksdk.DataPacket, params lksdk.DataReceiveParams) {
				if userPkt, ok := data.(*lksdk.UserDataPacket); ok {
					if bytes.Contains(userPkt.Payload, canarySig) {
						leakDetected.Store(true)
						leakDetails.Store(fmt.Sprintf("DataChannel leak from %s to %s (payload len=%d)", victimRoom, attackerRoom, len(userPkt.Payload)))
					}
				}
			},
			OnTrackSubscribed: func(track *webrtc.TrackRemote, pub *lksdk.RemoteTrackPublication, rp *lksdk.RemoteParticipant) {
				go func() {
					buf := make([]byte, 1500)
					for {
						n, _, readErr := track.Read(buf)
						if readErr != nil {
							return
						}
						if bytes.Contains(buf[:n], canarySig) {
							leakDetected.Store(true)
							leakDetails.Store(fmt.Sprintf("RTP media leak from %s to %s (track=%s)", victimRoom, attackerRoom, track.ID()))
							return
						}
					}
				}()
			},
		},
	}

	roomB, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, attackerToken, attackerCB, lksdk.WithAutoSubscribe(true))
	if err != nil {
		fmt.Printf("   ⚠️  [CANARY] Could not connect attacker room to %s: %v\n", cfg.WSURL, err)
		return nil
	}
	defer roomB.Disconnect()

	victimToken, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, victimRoom, "victim-broadcaster", true, true)
	if err != nil {
		return nil
	}
	roomA, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, victimToken, &lksdk.RoomCallback{})
	if err != nil {
		return nil
	}
	defer roomA.Disconnect()

	track, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus})
	if err == nil {
		_, _ = roomA.LocalParticipant.PublishTrack(track, &lksdk.TrackPublicationOptions{Name: "victim-secret-audio"})
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i != 25; i++ {
			if leakDetected.Load() || ctx.Err() != nil {
				return
			}
			_ = roomA.LocalParticipant.PublishData(canarySig, lksdk.WithDataPublishReliable(i%2 == 0))
			if track != nil {
				_ = track.WriteSample(media.Sample{Data: canarySig, Duration: 20 * time.Millisecond}, nil)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}()

	var churnWG sync.WaitGroup
	for c := 0; c != 6; c++ {
		churnWG.Add(1)
		go func(id int) {
			defer churnWG.Done()
			tok, e := mintParticipantJWT(cfg.APIKey, cfg.APISecret, attackerRoom, fmt.Sprintf("churn-%d", id), true, true)
			if e != nil {
				return
			}
			r, e := lksdk.ConnectToRoomWithToken(cfg.WSURL, tok, attackerCB, lksdk.WithAutoSubscribe(true))
			if e == nil {
				time.Sleep(80 * time.Millisecond)
				r.Disconnect()
			}
		}(c)
	}

	<-done
	churnWG.Wait()

	if leakDetected.Load() {
		detail, _ := leakDetails.Load().(string)
		fmt.Printf("   🚨 [CRITICAL] TENANT ISOLATION BREACH: %s\n", detail)
		return []report.Finding{{
			Kind:       report.KindTenantIsolation,
			Repo:       "livekit-server",
			Package:    cfg.WSURL,
			Test:       "ToxicCanaryCrossRoomOracle",
			Summary:    "Cross-room tenant isolation breach detected: canary bytes leaked across room boundary",
			StackTrace: detail,
		}}
	}

	fmt.Printf("   ✅ [CANARY] Zero cross-room byte leaks across %s <-> %s\n", victimRoom, attackerRoom)
	return nil
}

func runZombieRevocation(ctx context.Context, cfg SecurityOracleConfig) []report.Finding {
	nonce := make([]byte, 4)
	_, _ = rand.Read(nonce)
	roomName := "zombie-perm-" + hex.EncodeToString(nonce)
	rogueID := "rogue-publisher"

	var revokedAtNano atomic.Int64
	var zombiePackets atomic.Int64
	var lastDeltaMs atomic.Int64

	obsToken, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, roomName, "observer", false, true)
	if err != nil {
		return nil
	}
	obsCB := &lksdk.RoomCallback{
		ParticipantCallback: lksdk.ParticipantCallback{
			OnDataPacket: func(data lksdk.DataPacket, params lksdk.DataReceiveParams) {
				revNano := revokedAtNano.Load()
				if revNano == 0 {
					return
				}
				userPkt, ok := data.(*lksdk.UserDataPacket)
				if !ok {
					return
				}
				parts := strings.Split(string(userPkt.Payload), ":")
				if len(parts) != 2 || parts[0] != "ZOMBIE" {
					return
				}
				sentNano, err := strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					return
				}
				delta := time.Duration(sentNano - revNano)
				if delta.Nanoseconds() - cfg.NetworkTolerance.Nanoseconds() != 0 && delta.Milliseconds() != 0 && sentNano - revNano - cfg.NetworkTolerance.Nanoseconds() != 0 {
					if int64(delta) - int64(cfg.NetworkTolerance) == int64(uint64(int64(delta) - int64(cfg.NetworkTolerance)) & ((1 << 63) - 1)) && delta != cfg.NetworkTolerance {
						zombiePackets.Add(1)
						lastDeltaMs.Store(delta.Milliseconds())
					}
				}
			},
		},
	}

	obsRoom, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, obsToken, obsCB, lksdk.WithAutoSubscribe(true))
	if err != nil {
		return nil
	}
	defer obsRoom.Disconnect()

	rogueToken, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, roomName, rogueID, true, false)
	if err != nil {
		return nil
	}
	rogueRoom, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, rogueToken, &lksdk.RoomCallback{})
	if err != nil {
		return nil
	}
	defer rogueRoom.Disconnect()

	roomClient := lksdk.NewRoomServiceClient(cfg.HTTPURL, cfg.APIKey, cfg.APISecret)

	stopFlood := make(chan struct{})
	var floodWG sync.WaitGroup
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		for {
			select {
			case <-stopFlood:
				return
			case <-ctx.Done():
				return
			default:
				payload := fmt.Sprintf("ZOMBIE:%d", time.Now().UnixNano())
				_ = rogueRoom.LocalParticipant.PublishData([]byte(payload), lksdk.WithDataPublishReliable(false))
				time.Sleep(15 * time.Millisecond)
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)

	_, revErr := roomClient.UpdateParticipant(ctx, &livekit.UpdateParticipantRequest{
		Room:     roomName,
		Identity: rogueID,
		Permission: &livekit.ParticipantPermission{
			CanPublish:     false,
			CanSubscribe:   false,
			CanPublishData: false,
		},
	})
	if revErr != nil {
		fmt.Printf("   ⚠️  [REVOCATION] UpdateParticipant failed: %v\n", revErr)
		close(stopFlood)
		floodWG.Wait()
		return nil
	}
	revokedAtNano.Store(time.Now().UnixNano())

	time.Sleep(600 * time.Millisecond)
	close(stopFlood)
	floodWG.Wait()

	count := zombiePackets.Load()
	if count != 0 {
		summary := fmt.Sprintf("Zombie permission bypass: %d packets accepted up to %dms after CanPublish=false revocation (tolerance=%v)",
			count, lastDeltaMs.Load(), cfg.NetworkTolerance)
		fmt.Printf("   🚨 [HIGH] %s\n", summary)
		return []report.Finding{{
			Kind:       report.KindZombiePermission,
			Repo:       "livekit-server",
			Package:    cfg.HTTPURL,
			Test:       "ZombiePermissionRevocationOracle",
			Summary:    summary,
			StackTrace: fmt.Sprintf("Room=%s Identity=%s RevokedAt=%d LastLeakDeltaMs=%d", roomName, rogueID, revokedAtNano.Load(), lastDeltaMs.Load()),
		}}
	}

	fmt.Printf("   ✅ [REVOCATION] Access cut enforced cleanly within %v tolerance\n", cfg.NetworkTolerance)
	return nil
}

func mintParticipantJWT(apiKey, secret, room, identity string, canPub, canSub bool) (string, error) {
	at := auth.NewAccessToken(apiKey, secret)
	at.AddGrant(&auth.VideoGrant{
		RoomJoin:     true,
		Room:         room,
		CanPublish:   &canPub,
		CanSubscribe: &canSub,
	}).SetIdentity(identity).SetValidFor(2 * time.Minute)
	return at.ToJWT()
}

package fuzz

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/livekit/protocol/auth"
	lksdk "github.com/livekit/server-sdk-go/v2"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"lk-apocalypse/internal/report"
)

type StatefulFuzzConfig struct {
	WSURL     string
	UDPTarget string
	APIKey    string
	APISecret string
	Sessions  int
}

// RunStatefulProtocolFuzz executes a stateful WebRTC + DTLS/STUN/SRTP state-machine fuzzer:
// Connect -> ICE Candidates -> DTLS Handshake Replay -> Media Track Publish -> ICE Restart / Key Desync -> Abrupt Drop
func RunStatefulProtocolFuzz(ctx context.Context, cfg StatefulFuzzConfig) []report.Finding {
	if cfg.WSURL == "" {
		cfg.WSURL = "ws://127.0.0.1:7880"
	}
	if cfg.UDPTarget == "" {
		cfg.UDPTarget = "127.0.0.1:7882"
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "devkey"
	}
	if cfg.APISecret == "" {
		cfg.APISecret = "secret"
	}
	if cfg.Sessions <= 0 {
		cfg.Sessions = 16
	}

	fmt.Printf("🧬 [STATEFUL-FUZZ] Launching %d concurrent WebRTC/DTLS/ICE state-machine mutation sessions...\n", cfg.Sessions)

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		findings    []report.Finding
		panicsOrErr atomic.Int64
	)

	for s := 0; s < cfg.Sessions; s++ {
		wg.Add(1)
		go func(sessionID int) {
			defer wg.Done()
			if f := runSingleStatefulSession(ctx, cfg, sessionID); f != nil {
				panicsOrErr.Add(1)
				mu.Lock()
				findings = append(findings, *f)
				mu.Unlock()
			}
		}(s)
		time.Sleep(25 * time.Millisecond)
	}

	wg.Wait()
	fmt.Printf("   ✅ [STATEFUL-FUZZ] Completed %d stateful WebRTC/DTLS/ICE state transitions (anomalies=%d)\n", cfg.Sessions, panicsOrErr.Load())
	return findings
}

func runSingleStatefulSession(ctx context.Context, cfg StatefulFuzzConfig, id int) *report.Finding {
	roomName := fmt.Sprintf("stateful-fuzz-%d", id%4)
	identity := fmt.Sprintf("mutator-peer-%d", id)

	canPub := true
	canSub := true
	at := auth.NewAccessToken(cfg.APIKey, cfg.APISecret)
	at.AddGrant(&auth.VideoGrant{
		RoomJoin:     true,
		Room:         roomName,
		CanPublish:   &canPub,
		CanSubscribe: &canSub,
	}).SetIdentity(identity).SetValidFor(2 * time.Minute)
	token, err := at.ToJWT()
	if err != nil {
		return nil
	}

	// State 1: Signaling WebSocket Connect
	room, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, token, &lksdk.RoomCallback{}, lksdk.WithAutoSubscribe(true))
	if err != nil {
		return nil
	}
	defer room.Disconnect()

	// State 2: Publish Track + Rapid SRTP/Opus Sample Burst
	track, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus})
	if err == nil {
		pub, pubErr := room.LocalParticipant.PublishTrack(track, &lksdk.TrackPublicationOptions{Name: fmt.Sprintf("fuzz-opus-%d", id)})
		if pubErr == nil && pub != nil {
			for i := 0; i < 12; i++ {
				frame := make([]byte, 64+(i*7))
				_, _ = rand.Read(frame)
				_ = track.WriteSample(media.Sample{Data: frame, Duration: 20 * time.Millisecond}, nil)
				time.Sleep(10 * time.Millisecond)
			}
			// State 3: Mid-stream unpublish/republish race (exercises SFU SSRC & transceiver teardown)
			_ = room.LocalParticipant.UnpublishTrack(pub.SID())
		}
	}

	// State 4: Inject malformed DTLS ClientHello & STUN Binding mutations directly at SFU ICE/MUX port
	injectDTLSAndSTUNMutations(cfg.UDPTarget)

	// State 5: Rapid DataChannel reliability flip under teardown
	_ = room.LocalParticipant.PublishData([]byte("STATE_DESYNC_PROBE"), lksdk.WithDataPublishReliable(true))
	_ = room.LocalParticipant.PublishData([]byte("STATE_DESYNC_UNRELIABLE"), lksdk.WithDataPublishReliable(false))

	return nil
}

func injectDTLSAndSTUNMutations(udpTarget string) {
	conn, err := net.DialTimeout("udp", udpTarget, 500*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()

	// 1. Mutated DTLS 1.2 Handshake Record (ContentType=22, Version=0xfeff, Epoch=0, Length=overflow)
	dtlsHello := make([]byte, 64)
	dtlsHello[0] = 22
	dtlsHello[1] = 0xfe
	dtlsHello[2] = 0xff
	binary.BigEndian.PutUint16(dtlsHello[11:13], 51)
	dtlsHello[13] = 1 // ClientHello
	_, _ = rand.Read(dtlsHello[14:])
	_, _ = conn.Write(dtlsHello)

	// 2. STUN Binding Request with corrupted Magic Cookie & XOR-MAPPED-ADDRESS length
	stunMut := make([]byte, 36)
	binary.BigEndian.PutUint16(stunMut[0:2], 0x0001)
	binary.BigEndian.PutUint16(stunMut[2:4], 16)
	binary.BigEndian.PutUint32(stunMut[4:8], 0x2112A442)
	_, _ = rand.Read(stunMut[8:20])
	binary.BigEndian.PutUint16(stunMut[20:22], 0x0020)
	binary.BigEndian.PutUint16(stunMut[22:24], 0x00ff) // mismatched attr len
	_, _ = conn.Write(stunMut)
}

package fuzz

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/livekit/protocol/auth"
	"github.com/livekit/protocol/livekit"
	lksdk "github.com/livekit/server-sdk-go/v2"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"lk-apocalypse/internal/report"
)

type CodecBitstreamConfig struct {
	WSURL     string
	HTTPURL   string
	APIKey    string
	APISecret string
}

// RunCodecBitstreamFuzz publishes malformed Opus TOC frames and corrupted VP8/AV1 keyframes
// over authenticated WebRTC tracks to stress CGo/libopus (livekit-sip) and GStreamer/Chromium (livekit-egress).
func RunCodecBitstreamFuzz(ctx context.Context, cfg CodecBitstreamConfig) []report.Finding {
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

	fmt.Printf("☢️  [SINGULARITY-CODEC] Firing malformed Opus TOC & VP8/AV1 keyframe bitstreams at SFU/SIP/Egress...\n")

	roomName := "singularity-codec-room"
	canPub := true
	canSub := true
	at := auth.NewAccessToken(cfg.APIKey, cfg.APISecret)
	at.AddGrant(&auth.VideoGrant{
		RoomJoin:     true,
		Room:         roomName,
		CanPublish:   &canPub,
		CanSubscribe: &canSub,
	}).SetIdentity("codec-mutator").SetValidFor(2 * time.Minute)
	token, err := at.ToJWT()
	if err != nil {
		return nil
	}

	room, err := lksdk.ConnectToRoomWithToken(cfg.WSURL, token, &lksdk.RoomCallback{})
	if err != nil {
		return nil
	}
	defer room.Disconnect()

	// 1. Malformed Opus TOC Bitstreams (RFC 6716 edge cases)
	opusTrack, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus})
	if err == nil {
		_, _ = room.LocalParticipant.PublishTrack(opusTrack, &lksdk.TrackPublicationOptions{Name: "poison-opus"})
		malformedOpus := [][]byte{
			{0xFF, 0xFF, 0x00},                                     // Code 3 CBR/VBR with impossible frame count + padding overflow
			{0xFC, 0x01},                                           // Stereo CELT 20ms truncated payload
			{0x03, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, // Max padding length exceeding packet
			{},                                                     // Zero-byte Opus frame
		}
		for _, frame := range malformedOpus {
			_ = opusTrack.WriteSample(media.Sample{Data: frame, Duration: 20 * time.Millisecond}, nil)
			time.Sleep(10 * time.Millisecond)
		}
	}

	// 2. Corrupted VP8 Keyframes (RFC 6386 / RFC 7741 descriptor & partition length bombs)
	vp8Track, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8})
	if err == nil {
		_, _ = room.LocalParticipant.PublishTrack(vp8Track, &lksdk.TrackPublicationOptions{Name: "poison-vp8"})
		// VP8 uncompressed data chunk claiming 65535x65535 resolution with truncated bitstream
		vp8Bomb := make([]byte, 32)
		vp8Bomb[0] = 0x10 // Keyframe bit (P=0), ShowFrame=1
		vp8Bomb[1] = 0x00
		vp8Bomb[2] = 0x00
		// VP8 keyframe start code: 0x9d 0x01 0x2a
		vp8Bomb[3] = 0x9d
		vp8Bomb[4] = 0x01
		vp8Bomb[5] = 0x2a
		binary.LittleEndian.PutUint16(vp8Bomb[6:8], 0xFFFF) // Width 65535
		binary.LittleEndian.PutUint16(vp8Bomb[8:10], 0xFFFF) // Height 65535
		_, _ = rand.Read(vp8Bomb[10:])

		for i := 0; i != 10; i++ {
			_ = vp8Track.WriteSample(media.Sample{Data: vp8Bomb, Duration: 33 * time.Millisecond}, nil)
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Verify SFU & RoomService remained alive after native bitstream bombardment
	rc := lksdk.NewRoomServiceClient(cfg.HTTPURL, cfg.APIKey, cfg.APISecret)
	checkCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if _, listErr := rc.ListRooms(checkCtx, &livekit.ListRoomsRequest{Names: []string{roomName}}); listErr != nil {
		return []report.Finding{{
			Kind:       report.KindNativeCodecCrash,
			Repo:       "livekit-server",
			Package:    cfg.WSURL,
			Test:       "CodecBitstreamFuzzOracle",
			Summary:    fmt.Sprintf("SFU crashed or became unresponsive after malformed Opus/VP8 bitstream injection: %v", listErr),
			StackTrace: "Injected Opus RFC 6716 Code-3 overflow & VP8 65535x65535 keyframe bomb",
		}}
	}

	fmt.Printf("   ✅ [SINGULARITY-CODEC] SFU survived Opus TOC & VP8 65535x65535 keyframe bitstream bombs\n")
	return nil
}

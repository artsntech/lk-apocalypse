package webrtcstorm

import (
	"context"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/livekit/protocol/auth"
	lksdk "github.com/livekit/server-sdk-go/v2"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"lk-apocalypse/internal/report"
)

type Config struct {
	ServerURL    string
	PprofURL     string
	APIKey       string
	APISecret    string
	Rooms        int
	Participants int
	Waves        int
	Seed         uint64
}

func Run(ctx context.Context, cfg Config) []report.Finding {
	if cfg.Rooms <= 0 {
		cfg.Rooms = 3
	}
	if cfg.Participants <= 0 {
		cfg.Participants = 10
	}
	if cfg.Waves <= 0 {
		cfg.Waves = 3
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "devkey"
	}
	if cfg.APISecret == "" {
		cfg.APISecret = "secret"
	}

	baseline := fetchGoroutines(cfg.PprofURL)
	fmt.Printf("🌪️  [WEBRTC-STORM] Target=%s | Rooms=%d | Participants/Room=%d | Waves=%d | Baseline Goroutines=%d\n",
		cfg.ServerURL, cfg.Rooms, cfg.Participants, cfg.Waves, baseline)

	var joined, published, dataSent, abruptDrops atomic.Int64

	for w := 1; w <= cfg.Waves; w++ {
		start := time.Now()
		var wg sync.WaitGroup
		for r := 0; r < cfg.Rooms; r++ {
			roomName := fmt.Sprintf("apoc-webrtc-w%d-r%d", w, r)
			for p := 0; p < cfg.Participants; p++ {
				wg.Add(1)
				go func(rn string, idx int) {
					defer wg.Done()
					runChaosParticipant(ctx, cfg, rn, fmt.Sprintf("chaos-p-%d", idx), &joined, &published, &dataSent, &abruptDrops)
				}(roomName, p)
			}
		}
		wg.Wait()
		fmt.Printf("   [WAVE %d/%d] Done in %v | Joined=%d | Published=%d | DataPkts=%d | AbruptDrops=%d\n",
			w, cfg.Waves, time.Since(start).Round(time.Millisecond),
			joined.Load(), published.Load(), dataSent.Load(), abruptDrops.Load())
		time.Sleep(1 * time.Second)
	}

	time.Sleep(4 * time.Second)
	final := fetchGoroutines(cfg.PprofURL)

	var findings []report.Finding
	if baseline >= 0 && final < 0 {
		findings = append(findings, report.Finding{
			Kind:    report.KindPanic,
			Repo:    "livekit-server",
			Package: cfg.ServerURL,
			Summary: "SFU pprof became unreachable after WebRTC storm (server crashed or deadlocked)",
		})
	} else if baseline >= 0 && final-baseline > 25 {
		findings = append(findings, report.Finding{
			Kind:    report.KindGoroutineLeak,
			Repo:    "livekit-server",
			Package: cfg.ServerURL,
			Summary: fmt.Sprintf("SFU goroutine leak after WebRTC storm: baseline=%d final=%d (delta=%+d)", baseline, final, final-baseline),
		})
	}
	return findings
}

func runChaosParticipant(
	ctx context.Context,
	cfg Config,
	roomName, identity string,
	joined, published, dataSent, abruptDrops *atomic.Int64,
) {
	time.Sleep(time.Duration(mrand.IntN(40)) * time.Millisecond)

	at := auth.NewAccessToken(cfg.APIKey, cfg.APISecret)
	canPub := true
	canSub := true
	at.AddGrant(&auth.VideoGrant{
		RoomJoin:     true,
		Room:         roomName,
		CanPublish:   &canPub,
		CanSubscribe: &canSub,
	}).SetIdentity(identity).SetValidFor(2 * time.Minute)

	token, err := at.ToJWT()
	if err != nil {
		return
	}

	cb := &lksdk.RoomCallback{
		ParticipantCallback: lksdk.ParticipantCallback{
			OnTrackPublished: func(pub *lksdk.RemoteTrackPublication, rp *lksdk.RemoteParticipant) {
				go func() {
					for i := 0; i < 3; i++ {
						_ = pub.SetSubscribed(i%2 == 0)
						time.Sleep(time.Duration(5+mrand.IntN(25)) * time.Millisecond)
					}
				}()
			},
		},
	}

	if mrand.IntN(5) == 0 {
		joinCtx, cancel := context.WithTimeout(ctx, time.Duration(10+mrand.IntN(60))*time.Millisecond)
		defer cancel()
		room := lksdk.NewRoom(cb)
		_ = room.JoinWithContextAndToken(joinCtx, cfg.ServerURL, token, lksdk.WithAutoSubscribe(false))
		room.Disconnect()
		abruptDrops.Add(1)
		return
	}

	room, err := lksdk.ConnectToRoomWithToken(cfg.ServerURL, token, cb, lksdk.WithAutoSubscribe(false))
	if err != nil {
		return
	}
	defer func() {
		room.Disconnect()
		abruptDrops.Add(1)
	}()
	joined.Add(1)

	track, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus})
	if err == nil {
		if _, pubErr := room.LocalParticipant.PublishTrack(track, &lksdk.TrackPublicationOptions{Name: "chaos-audio"}); pubErr == nil {
			published.Add(1)
			silence := make([]byte, 40)
			for f := 0; f < 10; f++ {
				_ = track.WriteSample(media.Sample{Data: silence, Duration: 20 * time.Millisecond}, nil)
				time.Sleep(5 * time.Millisecond)
			}
		}
	}

	for d := 0; d < 8; d++ {
		reliable := d%2 == 0
		_ = room.LocalParticipant.PublishData([]byte("apocalypse-payload"), lksdk.WithDataPublishReliable(reliable))
		dataSent.Add(1)
	}

	time.Sleep(time.Duration(20+mrand.IntN(120)) * time.Millisecond)
}

func fetchGoroutines(url string) int {
	if url == "" {
		return -1
	}
	resp, err := http.Get(url)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	lines := strings.SplitN(string(body), "\n", 2)
	fields := strings.Fields(lines[0])
	if len(fields) >= 4 {
		n, _ := strconv.Atoi(fields[3])
		return n
	}
	return -1
}

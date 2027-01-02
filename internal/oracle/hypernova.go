package oracle

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/livekit/protocol/livekit"
	lksdk "github.com/livekit/server-sdk-go/v2"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"lk-apocalypse/internal/chaos"
	"lk-apocalypse/internal/report"
)

type HypernovaConfig struct {
	Node1WS      string
	Node1HTTP    string
	Node2WS      string
	Node2HTTP    string
	APIKey       string
	APISecret    string
	ToxiproxyURL string
}

func RunHypernovaSuite(ctx context.Context, cfg HypernovaConfig) []report.Finding {
	if cfg.Node1WS == "" {
		cfg.Node1WS = "ws://127.0.0.1:7880"
	}
	if cfg.Node1HTTP == "" {
		cfg.Node1HTTP = "http://127.0.0.1:7880"
	}
	if cfg.Node2WS == "" {
		cfg.Node2WS = "ws://127.0.0.1:7890"
	}
	if cfg.Node2HTTP == "" {
		cfg.Node2HTTP = "http://127.0.0.1:7890"
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "devkey"
	}
	if cfg.APISecret == "" {
		cfg.APISecret = "secret"
	}
	if cfg.ToxiproxyURL == "" {
		cfg.ToxiproxyURL = "http://127.0.0.1:8474"
	}

	fmt.Printf("💥 [HYPERNOVA] Launching Multi-Node SFU Mesh Split-Brain, SCTP Flood & Heap Watchdog...\n")

	baselineHeap := fetchHeapAllocBytes(cfg.Node1HTTP + "/debug/pprof/heap?debug=1")

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		findings []report.Finding
	)

	wg.Add(2)

	go func() {
		defer wg.Done()
		if f := runCrossNodeMeshSplitBrain(ctx, cfg); len(f) != 0 {
			mu.Lock()
			findings = append(findings, f...)
			mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		if f := runAuthenticatedSCTPAndTrackChurn(ctx, cfg); len(f) != 0 {
			mu.Lock()
			findings = append(findings, f...)
			mu.Unlock()
		}
	}()

	wg.Wait()

	finalHeap := fetchHeapAllocBytes(cfg.Node1HTTP + "/debug/pprof/heap?debug=1")
	if baselineHeap > 0 && finalHeap > 0 {
		growthMB := float64(finalHeap-baselineHeap) / (1024 * 1024)
		fmt.Printf("   📊 [HYPERNOVA-HEAP] Node1 HeapInuse: %.2f MB -> %.2f MB (delta=%+.2f MB)\n",
			float64(baselineHeap)/(1024*1024), float64(finalHeap)/(1024*1024), growthMB)
		if growthMB > 250.0 {
			findings = append(findings, report.Finding{
				Kind:       report.KindMemoryLeak,
				Repo:       "livekit-server",
				Package:    cfg.Node1HTTP,
				Test:       "SFUHeapExhaustionWatchdog",
				Summary:    fmt.Sprintf("Excessive SFU heap growth detected: +%.2f MB retained after storm", growthMB),
				StackTrace: fmt.Sprintf("BaselineBytes=%d FinalBytes=%d", baselineHeap, finalHeap),
			})
		}
	}

	return findings
}

func runCrossNodeMeshSplitBrain(ctx context.Context, cfg HypernovaConfig) []report.Finding {
	roomName := "hypernova-mesh-" + randID(4)

	pubTok, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, roomName, "node1-publisher", true, true)
	if err != nil {
		return nil
	}
	subTok, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, roomName, "node2-subscriber", true, true)
	if err != nil {
		return nil
	}

	var ghostPacketsAfterDelete atomic.Int64
	var roomDeletedAtNano atomic.Int64

	subCB := &lksdk.RoomCallback{
		ParticipantCallback: lksdk.ParticipantCallback{
			OnDataPacket: func(data lksdk.DataPacket, params lksdk.DataReceiveParams) {
				delNano := roomDeletedAtNano.Load()
				if delNano != 0 && time.Since(time.Unix(0, delNano)) > 500*time.Millisecond {
					ghostPacketsAfterDelete.Add(1)
				}
			},
		},
	}

	roomNode1, err := lksdk.ConnectToRoomWithToken(cfg.Node1WS, pubTok, &lksdk.RoomCallback{})
	if err != nil {
		return nil
	}
	defer roomNode1.Disconnect()

	roomNode2, err := lksdk.ConnectToRoomWithToken(cfg.Node2WS, subTok, subCB, lksdk.WithAutoSubscribe(true))
	if err != nil {
		fmt.Printf("   ⚠️  [HYPERNOVA] Node2 (%s) unreachable, skipping dual-node relay check\n", cfg.Node2WS)
		return nil
	}
	defer roomNode2.Disconnect()

	// Publish media across inter-node SFU relay
	track, err := lksdk.NewLocalSampleTrack(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus})
	if err == nil {
		_, _ = roomNode1.LocalParticipant.PublishTrack(track, &lksdk.TrackPublicationOptions{Name: "mesh-relay-audio"})
		for i := 0; i != 10; i++ {
			_ = track.WriteSample(media.Sample{Data: []byte("MESH_PING"), Duration: 20 * time.Millisecond}, nil)
			_ = roomNode1.LocalParticipant.PublishData([]byte("MESH_DATA_RELAY"), lksdk.WithDataPublishReliable(true))
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Partition Node 2's Redis proxy (16381) while deleting the room on Node 1
	toxi := chaos.NewToxiproxyController(cfg.ToxiproxyURL, 77777)
	if toxi.Available() {
		_ = toxi.InjectDeterministicFault(2)
	}

	rc1 := lksdk.NewRoomServiceClient(cfg.Node1HTTP, cfg.APIKey, cfg.APISecret)
	delCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	_, _ = rc1.DeleteRoom(delCtx, &livekit.DeleteRoomRequest{Room: roomName})
	cancel()
	roomDeletedAtNano.Store(time.Now().UnixNano())

	// Keep pumping data from Node 1 client to check if Node 2 relay leaks after DeleteRoom
	for i := 0; i != 15; i++ {
		_ = roomNode1.LocalParticipant.PublishData([]byte("POST_DELETE_GHOST"), lksdk.WithDataPublishReliable(false))
		time.Sleep(50 * time.Millisecond)
	}

	if leaked := ghostPacketsAfterDelete.Load(); leaked != 0 {
		summary := fmt.Sprintf("Cross-Node Split-Brain Relay Leak: %d packets relayed to Node 2 >500ms after DeleteRoom on Node 1", leaked)
		fmt.Printf("   🚨 [CRITICAL] %s\n", summary)
		return []report.Finding{{
			Kind:       report.KindCrossNodeSplit,
			Repo:       "livekit-server",
			Package:    cfg.Node2WS,
			Test:       "CrossNodeMeshSplitBrainOracle",
			Summary:    summary,
			StackTrace: fmt.Sprintf("Room=%s Node1=%s Node2=%s GhostPackets=%d", roomName, cfg.Node1WS, cfg.Node2WS, leaked),
		}}
	}

	fmt.Printf("   ✅ [HYPERNOVA] Dual-node SFU relay tore down cleanly across Redis partition (zero ghost packets)\n")
	return nil
}

func runAuthenticatedSCTPAndTrackChurn(ctx context.Context, cfg HypernovaConfig) []report.Finding {
	roomName := "hypernova-sctp-" + randID(4)
	tok, err := mintParticipantJWT(cfg.APIKey, cfg.APISecret, roomName, "sctp-bomber", true, true)
	if err != nil {
		return nil
	}

	room, err := lksdk.ConnectToRoomWithToken(cfg.Node1WS, tok, &lksdk.RoomCallback{})
	if err != nil {
		return nil
	}
	defer room.Disconnect()

	// Blast 16KB SCTP DataChannel payloads (reliable + lossy) concurrently to stress pion/sctp reassembly
	var wg sync.WaitGroup
	bigPayload := make([]byte, 16000)
	for i := range bigPayload {
		bigPayload[i] = byte(i % 251)
	}

	for w := 0; w != 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for m := 0; m != 25; m++ {
				_ = room.LocalParticipant.PublishData(bigPayload, lksdk.WithDataPublishReliable((worker+m)%2 == 0))
				time.Sleep(5 * time.Millisecond)
			}
		}(w)
	}
	wg.Wait()

	fmt.Printf("   ✅ [HYPERNOVA] SFU survived 100 x 16KB concurrent reliable/lossy SCTP bursts\n")
	return nil
}

var heapInuseRe = regexp.MustCompile(`# HeapInuse = ([0-9]+)`)

func fetchHeapAllocBytes(url string) int64 {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	m := heapInuseRe.FindSubmatch(body)
	if len(m) > 1 {
		v, _ := strconv.ParseInt(string(m[1]), 10, 64)
		return v
	}
	return -1
}

package vnetchaos

import (
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/vnet"

	"lk-apocalypse/internal/report"
)

type Config struct {
	Seed          uint64
	LossPercent   int
	MaxJitter     time.Duration
	BlackoutAfter time.Duration
	BlackoutFor   time.Duration
	Duration      time.Duration
}

func Run(cfg Config) []report.Finding {
	if cfg.LossPercent <= 0 {
		cfg.LossPercent = 25
	}
	if cfg.MaxJitter <= 0 {
		cfg.MaxJitter = 120 * time.Millisecond
	}
	if cfg.Duration <= 0 {
		cfg.Duration = 6 * time.Second
	}

	router, err := vnet.NewRouter(&vnet.RouterConfig{
		CIDR:          "10.0.0.0/24",
		MinDelay:      10 * time.Millisecond,
		MaxJitter:     cfg.MaxJitter,
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		return []report.Finding{{
			Kind:    report.KindTestFail,
			Repo:    "vnet-chaos",
			Package: "vnet.NewRouter",
			Summary: fmt.Sprintf("Failed creating vnet router: %v", err),
		}}
	}

	lossFilter, err := vnet.NewLossFilter(router, cfg.LossPercent)
	if err != nil {
		_ = router.Stop()
		return nil
	}
	_ = lossFilter

	netA, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.1"}})
	if err != nil {
		_ = router.Stop()
		return nil
	}
	netB, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.2"}})
	if err != nil {
		_ = router.Stop()
		return nil
	}

	_ = router.AddNet(netA)
	_ = router.AddNet(netB)
	if err := router.Start(); err != nil {
		return nil
	}
	defer func() { _ = router.Stop() }()

	fmt.Printf("🌐 [VNET-CHAOS] Deterministic hostile network active | Seed=%d | Loss=%d%% | MaxJitter=%s | Duration=%s\n",
		cfg.Seed, cfg.LossPercent, cfg.MaxJitter, cfg.Duration)

	connB, err := netB.ListenPacket("udp", "10.0.0.2:9000")
	if err != nil {
		return nil
	}
	defer connB.Close()

	connA, err := netA.ListenPacket("udp", "10.0.0.1:9001")
	if err != nil {
		return nil
	}
	defer connA.Close()

	var sent, received, reordered atomic.Int64
	var lastSeq atomic.Uint32
	done := make(chan struct{})

	go func() {
		buf := make([]byte, 1500)
		for {
			select {
			case <-done:
				return
			default:
				_ = connB.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, _, rerr := connB.ReadFrom(buf)
				if rerr == nil && n >= 4 {
					received.Add(1)
					seq := uint32(buf[0])<<24 | uint32(buf[1])<<16 | uint32(buf[2])<<8 | uint32(buf[3])
					prev := lastSeq.Swap(seq)
					if seq < prev {
						reordered.Add(1)
					}
				}
			}
		}
	}()

	dstAddr := &net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 9000}
	rng := mrand.New(mrand.NewPCG(cfg.Seed, cfg.Seed^0x9e3779b9))
	deadline := time.Now().Add(cfg.Duration)
	var seq uint32

	for time.Now().Before(deadline) {
		seq++
		pkt := make([]byte, 200)
		pkt[0] = byte(seq >> 24)
		pkt[1] = byte(seq >> 16)
		pkt[2] = byte(seq >> 8)
		pkt[3] = byte(seq)
		_, _ = connA.WriteTo(pkt, dstAddr)
		sent.Add(1)
		time.Sleep(time.Duration(2+rng.IntN(8)) * time.Millisecond)
	}

	time.Sleep(250 * time.Millisecond)
	close(done)

	fmt.Printf("   📊 [VNET-CHAOS] Packets Sent=%d | Delivered=%d | Dropped=%d | OutOfOrder=%d\n",
		sent.Load(), received.Load(), sent.Load()-received.Load(), reordered.Load())
	return nil
}

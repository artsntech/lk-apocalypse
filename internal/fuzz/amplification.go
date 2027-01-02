package fuzz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"lk-apocalypse/internal/report"
)

type AmplificationConfig struct {
	Targets        []string // Ex: ["127.0.0.1:5060", "127.0.0.1:7882"]
	ProbesPerTarget int
	MaxRatio       float64 // Ex: 5.0 (se responder > 5x os bytes enviados)
}

func RunAmplificationAudit(ctx context.Context, cfg AmplificationConfig) []report.Finding {
	if cfg.ProbesPerTarget <= 0 {
		cfg.ProbesPerTarget = 100
	}
	if cfg.MaxRatio <= 0 {
		cfg.MaxRatio = 5.0
	}

	var findings []report.Finding

	for _, target := range cfg.Targets {
		conn, err := net.DialTimeout("udp", target, time.Second)
		if err != nil {
			continue
		}

		var worstRatio float64
		var worstPayload []byte
		var worstRespLen int

		for i := 0; i < cfg.ProbesPerTarget && ctx.Err() == nil; i++ {
			pkt := generateMutatedProbe(i)
			_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))

			if _, err := conn.Write(pkt); err != nil {
				continue
			}

			buf := make([]byte, 4096)
			totalResp := 0
			for {
				n, rerr := conn.Read(buf)
				if rerr != nil {
					break
				}
				totalResp += n
			}

			if len(pkt) > 0 && totalResp > 0 {
				ratio := float64(totalResp) / float64(len(pkt))
				if ratio > worstRatio {
					worstRatio = ratio
					worstPayload = append([]byte(nil), pkt...)
					worstRespLen = totalResp
				}
			}
		}
		_ = conn.Close()

		if worstRatio >= cfg.MaxRatio {
			summary := fmt.Sprintf("UDP Amplification vector on %s: sent %d bytes -> received %d bytes (ratio %.1fx)",
				target, len(worstPayload), worstRespLen, worstRatio)
			fmt.Printf("   🚨 [AMPLIFICATION] %s\n", summary)
			findings = append(findings, report.Finding{
				Kind:       report.KindDDoSAmplification,
				Repo:       "cluster",
				Package:    target,
				Test:       "UDPAmplificationFuzzer",
				Summary:    summary,
				StackTrace: fmt.Sprintf("Trigger Payload (hex): %s", hex.EncodeToString(worstPayload)),
			})
		} else {
			fmt.Printf("   ✅ [AMPLIFICATION] %s clean (max ratio=%.2fx)\n", target, worstRatio)
		}
	}

	return findings
}

func generateMutatedProbe(seed int) []byte {
	switch seed % 3 {
	case 0:
		// STUN Binding Request minimalista (20 bytes) com Magic Cookie válido
		pkt := make([]byte, 20)
		pkt[0], pkt[1] = 0x00, 0x01 // Binding Request
		pkt[4], pkt[5], pkt[6], pkt[7] = 0x21, 0x12, 0xA4, 0x42
		_, _ = rand.Read(pkt[8:20])
		return pkt
	case 1:
		// SIP OPTIONS compacto
		return []byte("OPTIONS sip:1@1 SIP/2.0\r\nVia: SIP/2.0/UDP 1.1.1.1;branch=z9hG4bK1\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:c@d>\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	default:
		// Payload aleatório curto (8 a 32 bytes)
		b := make([]byte, 8+(seed%24))
		_, _ = rand.Read(b)
		return b
	}
}

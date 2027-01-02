package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/livekit/protocol/livekit"
	lksdk "github.com/livekit/server-sdk-go/v2"

	"lk-apocalypse/internal/chaos"
	"lk-apocalypse/internal/config"
	"lk-apocalypse/internal/fuzz"
	"lk-apocalypse/internal/leakhunt"
	"lk-apocalypse/internal/oracle"
	"lk-apocalypse/internal/report"
	"lk-apocalypse/internal/static"
	"lk-apocalypse/internal/suite"
	"lk-apocalypse/internal/triage"
	"lk-apocalypse/internal/vnetchaos"
	"lk-apocalypse/internal/webrtcstorm"
)

type Stats struct {
	InvitesSent     atomic.Int64
	Responses1xx    atomic.Int64
	Responses2xx    atomic.Int64
	Responses4xx5xx atomic.Int64
	CancelsSent     atomic.Int64
	ByesSent        atomic.Int64
	RtpPacketsSent  atomic.Int64
	ReadTimeouts    atomic.Int64
}

func main() {
	mode := flag.String("mode", "suite", "Execution mode: suite, vet, fuzz, leak-hunt, webrtc-storm, vnet, cluster, or all")
	fuzzTime := flag.Duration("fuzz-time", 10*time.Second, "Duration per Fuzz* target in fuzz mode")
	reposCSV := flag.String("repos", "../livekit,../sip,../ingress,../egress,../protocol,../agents,../agents-js", "Comma-separated paths to local LiveKit repositories")
	pkgFilter := flag.String("filter", "", "Optional package substring filter for suite mode (e.g. pkg/rtc, pkg/sip)")
	race := flag.Bool("race", true, "Enable Go race detector (-race) in suite mode")
	shuffle := flag.Bool("shuffle", true, "Enable random test execution order (-shuffle=on) in suite mode")
	count := flag.Int("count", 1, "Repeat each test N times (-count=N) in suite mode")
	workers := flag.Int("workers", 4, "Concurrent package workers in suite mode")
	pkgTimeout := flag.Duration("pkg-timeout", 3*time.Minute, "Timeout per Go package in suite mode")
	reportMD := flag.String("report-md", "report.md", "Output Markdown report path")
	reportJSON := flag.String("report-json", "report.json", "Output JSON report path")
	reportHTML := flag.String("report-html", "report.html", "Output interactive HTML dashboard path")
	reportSARIF := flag.String("report-sarif", "report.sarif", "Output OASIS SARIF v2.1.0 security report path")
	replayPath := flag.String("replay", "", "Path to previous report.json to deterministically replay failing/racy tests")
	baselinePath := flag.String("baseline", "", "Optional previous report.json to compute new regressions vs fixed diff")
	diffBase := flag.String("diff", "", "Optional git ref (e.g. origin/main, upstream/master) to audit only changed files")
	buildTags := flag.String("tags", "", "Optional Go build tags (e.g. test_dep)")

	target := flag.String("target", "127.0.0.1:5060", "Target SIP server (cluster mode)")
	pprofURL := flag.String("pprof", "http://localhost:6060/debug/pprof/goroutine?debug=1", "livekit-sip pprof URL (cluster mode)")
	calls := flag.Int("calls", 500, "Total concurrent chaos calls per wave (cluster mode)")
	waves := flag.Int("waves", 5, "Number of waves (cluster mode)")
	did := flag.String("did", "+15550100000", "Target phone number / DID (cluster mode)")
	seed := flag.Uint64("seed", 8492017, "Deterministic simulation seed")
	toxiproxyURL := flag.String("toxiproxy", "http://127.0.0.1:8474", "Toxiproxy admin API URL (cluster mode)")
	nodesCSV := flag.String("nodes", "http://127.0.0.1:7880,http://127.0.0.1:7890", "Comma-separated LiveKit SFU node URLs (cluster mode)")
	targetCfgPath := flag.String("target-config", "", "Optional YAML profile to target non-LiveKit Go repositories and endpoints")
	flag.Parse()

	prof, cfgErr := config.LoadProfile(*targetCfgPath)
	if cfgErr != nil {
		fmt.Printf("⚠️  Failed loading target config: %v\n", cfgErr)
		os.Exit(1)
	}
	if *targetCfgPath != "" {
		fmt.Printf("🎯 [TARGET] Loaded profile %q (driver=%s)\n", prof.Name, prof.Driver)
		if len(prof.Repos) > 0 {
			*reposCSV = strings.Join(prof.Repos, ",")
		}
		if prof.PprofURL != "" {
			*pprofURL = prof.PprofURL
		}
	}

	baselineFDs, _ := oracle.CheckOSFileDescriptorLeak(-1, "")
	rep := &report.AuditReport{
		GeneratedAt: time.Now(),
		Mode:        *mode,
		RaceEnabled: *race,
		Shuffle:     *shuffle,
	}

	runVet := *mode == "vet" || *mode == "all"
	runSuite := *mode == "suite" || *mode == "all"
	runFuzz := *mode == "fuzz" || *mode == "all"
	runLeakHunt := *mode == "leak-hunt" || *mode == "all"
	runVNet := *mode == "vnet" || *mode == "all"
	runWebRTC := *mode == "webrtc-storm" || *mode == "all"
	runCluster := *mode == "cluster" || *mode == "all"
	runSecurity := *mode == "security" || *mode == "all"

	var repos []string
	for _, r := range strings.Split(*reposCSV, ",") {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			repos = append(repos, trimmed)
		}
	}

	if runVet {
		rep.Findings = append(rep.Findings, static.Run(context.Background(), static.Options{Repos: repos, DiffBase: *diffBase, BuildTags: *buildTags, CGOEnabled: *race})...)
	}

	if *replayPath != "" {
		summaries, findings, rerr := suite.Replay(context.Background(), *replayPath, repos, *count)
		if rerr != nil {
			fmt.Printf("⚠️  Replay failed: %v\n", rerr)
		}
		rep.Mode = "replay"
		rep.Repos = summaries
		rep.Findings = append(rep.Findings, findings...)
	} else if runSuite {
		fmt.Printf("🔬 LK-APOCALYPSE SUITE | Repos: %v | Race: %v | Shuffle: %v | Count: %d\n\n", repos, *race, *shuffle, *count)
		summaries, findings := suite.Run(context.Background(), suite.Options{
			Repos:       repos,
			Race:        *race,
			Shuffle:     *shuffle,
			Count:       *count,
			Timeout:     *pkgTimeout,
			Concurrency: *workers,
			PkgFilter:   *pkgFilter,
		})
		rep.Repos = summaries
		rep.Findings = append(rep.Findings, findings...)
	}

	if runFuzz {
		rep.Findings = append(rep.Findings, fuzz.Run(context.Background(), repos, *fuzzTime)...)
		rep.Findings = append(rep.Findings, fuzz.RunStatefulProtocolFuzz(context.Background(), fuzz.StatefulFuzzConfig{WSURL: "ws://127.0.0.1:7880", UDPTarget: "127.0.0.1:7882", APIKey: "devkey", APISecret: "secret", Sessions: 16})...)
	}

	if runLeakHunt {
		rep.Findings = append(rep.Findings, leakhunt.Run(context.Background(), repos, *pkgFilter, *buildTags, *pkgTimeout)...)
	}

	if runVNet {
		rep.Findings = append(rep.Findings, vnetchaos.Run(vnetchaos.Config{Seed: *seed})...)
	}

	if runWebRTC {
		rep.Findings = append(rep.Findings, webrtcstorm.Run(context.Background(), webrtcstorm.Config{ServerURL: "ws://127.0.0.1:7880", PprofURL: *pprofURL, Waves: *waves, Seed: *seed})...)
	}

	if runCluster {
		clusterSummary, clusterFindings := executeClusterChaos(*target, *pprofURL, *calls, *waves, *did, *seed, *toxiproxyURL, *nodesCSV)
		rep.Cluster = clusterSummary
		rep.Findings = append(rep.Findings, clusterFindings...)
	}

	if runSecurity && prof.Driver != "livekit" {
		genSSRF := chaos.RunGenericHTTPSSRFAudit(context.Background(), chaos.GenericSSRFConfig{
			BaseURL:      prof.HTTPURL,
			WebhookPaths: prof.WebhookPaths,
		})
		genAmp := fuzz.RunAmplificationAudit(context.Background(), fuzz.AmplificationConfig{
			Targets: prof.UDPTargets,
		})
		rep.Findings = append(rep.Findings, genSSRF...)
		rep.Findings = append(rep.Findings, genAmp...)
	}

	if runSecurity && prof.Driver == "livekit" {
	secFindings := oracle.RunSecurityOracles(context.Background(), oracle.SecurityOracleConfig{
		WSURL:     "ws://127.0.0.1:7880",
		HTTPURL:   "http://127.0.0.1:7880",
		APIKey:    "devkey",
		APISecret: "secret",
	})
	ampFindings := fuzz.RunAmplificationAudit(context.Background(), fuzz.AmplificationConfig{
		Targets: []string{*target, "127.0.0.1:7882"},
	})
	rep.Findings = append(rep.Findings, secFindings...)
	rep.Findings = append(rep.Findings, ampFindings...)
}

	if runSecurity && prof.Driver == "livekit" {
		codecFindings := fuzz.RunCodecBitstreamFuzz(context.Background(), fuzz.CodecBitstreamConfig{
			WSURL:     "ws://127.0.0.1:7880",
			HTTPURL:   "http://127.0.0.1:7880",
			APIKey:    "devkey",
			APISecret: "secret",
		})
		_, fdFindings := oracle.CheckOSFileDescriptorLeak(baselineFDs, "livekit_invariant.tla")
		rep.Findings = append(rep.Findings, codecFindings...)
		rep.Findings = append(rep.Findings, fdFindings...)
	}

	if err := rep.Save(*reportMD, *reportJSON); err != nil {
		fmt.Printf("⚠️  Failed saving reports: %v\n", err)
	}
	if *baselinePath != "" {
		if diff, derr := rep.DiffAgainst(*baselinePath); derr == nil {
			fmt.Printf("📉 [DIFF] New Regressions=%d | Fixed=%d | Unchanged=%d\n", len(diff.NewRegressions), len(diff.Fixed), diff.UnchangedCount)
			if rawMD, rerr := os.ReadFile(*reportMD); rerr == nil {
				_ = os.WriteFile(*reportMD, append(rawMD, []byte(report.RenderDiffMarkdown(diff))...), 0644)
			}
		}
	}
	if err := rep.SaveHTML(*reportHTML); err != nil {
		fmt.Printf("⚠️  Failed saving HTML dashboard: %v\n", err)
	}
	if err := rep.SaveSARIF(*reportSARIF); err != nil {
		fmt.Printf("⚠️  Failed saving SARIF report: %v\n", err)
	}
	if len(rep.Findings) > 0 {
		if repros, rerr := triage.GenerateReproducers(rep, "reproducers"); rerr == nil && len(repros) > 0 {
			fmt.Printf("🧬 [TRIAGE] Generated %d standalone minimized reproducer(s) in ./reproducers/\n", len(repros))
		}
	}
	fmt.Printf("\n📄 Reports saved to %s, %s, and %s (Total findings: %d)\n", *reportMD, *reportJSON, *reportHTML, len(rep.Findings))

	if len(rep.Findings) > 0 {
		os.Exit(1)
	}
}

func executeClusterChaos(target, pprofURL string, calls, waves int, did string, seed uint64, toxiproxyURL, nodesCSV string) (*report.ClusterSummary, []report.Finding) {
	fmt.Printf("🔥 LK-APOCALYPSE DST INITIATED | Seed: %d | Target: %s | Calls/Wave: %d | Waves: %d\n", seed, target, calls, waves)
	toxi := chaos.NewToxiproxyController(toxiproxyURL, seed)
	toxiActive := toxi.Available()
	if toxiActive {
		if err := toxi.SetupClusterProxies(); err != nil {
			fmt.Printf("⚠️  Toxiproxy setup error: %v\n", err)
			toxiActive = false
		} else {
			fmt.Printf("🧪 [DST] Toxiproxy fault proxies armed (ports 16379/16380/16381 -> 6379)\n")
		}
	}
	var nodes []string
	for _, n := range strings.Split(nodesCSV, ",") {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			nodes = append(nodes, trimmed)
		}
	}
	probe := oracle.NewLinearizabilityProbe(nodes, "devkey", "secret")

	if len(nodes) > 0 {
		provisionSIPCluster(nodes[0], "devkey", "secret", did)
	}

	baselineGoroutines := fetchGoroutineCount(pprofURL)
	if baselineGoroutines < 0 {
		fmt.Printf("⚠️  WARNING: Could not reach pprof at %s (is livekit-sip running with pprof_port: 6060?)\n\n", pprofURL)
	} else {
		fmt.Printf("[FORENSICS] Baseline Goroutines: %d\n\n", baselineGoroutines)
	}

	var stats Stats

	for w := 1; w <= waves; w++ {
		waveStart := time.Now()
		var wg sync.WaitGroup
		wg.Add(calls)
		if toxiActive {
			go func(waveNum int) {
				ev := toxi.InjectDeterministicFault(waveNum)
				fmt.Printf("⚡ [DST FAULT] Wave %d | Proxy: %s | Toxic: %s | Duration: %v\n", ev.Wave, ev.TargetProxy, ev.FaultType, ev.Duration)
			}(w)
		}
		go probe.RunConcurrentProbe(fmt.Sprintf("dst-room-%d", w), 6)

		for i := 0; i < calls; i++ {
			go func(callIdx int) {
				defer wg.Done()
				time.Sleep(time.Duration(mrand.IntN(15000)) * time.Microsecond)
				runChaosCall(target, did, w, callIdx, &stats)
			}(i)
		}

		wg.Wait()
		fmt.Printf("[WAVE %d/%d] Done in %v | Sent: %d | 1xx: %d | 2xx: %d | 4xx/5xx: %d | CANCEL: %d | BYE: %d | RTP: %d\n",
			w, waves, time.Since(waveStart).Round(time.Millisecond),
			stats.InvitesSent.Load(), stats.Responses1xx.Load(), stats.Responses2xx.Load(),
			stats.Responses4xx5xx.Load(), stats.CancelsSent.Load(), stats.ByesSent.Load(), stats.RtpPacketsSent.Load(),
		)
		time.Sleep(1500 * time.Millisecond)
	}

	fmt.Println("\n⏳ Waiting 8s for SIP timers (Timer B/D/F/J) to settle before forensic audit...")
	time.Sleep(8 * time.Second)

	finalGoroutines := fetchGoroutineCount(pprofURL)
	ok, totalOps := probe.VerifyWithHTML("porcupine-trace.html")

	var findings []report.Finding
	if finalGoroutines < 0 {
		findings = append(findings, report.Finding{
			Kind:    report.KindPanic,
			Repo:    "cluster",
			Package: target,
			Summary: "pprof unreachable after storm (server panicked or deadlocked)",
		})
	} else if finalGoroutines-baselineGoroutines > 15 {
		findings = append(findings, report.Finding{
			Kind:    report.KindGoroutineLeak,
			Repo:    "cluster",
			Package: target,
			Summary: fmt.Sprintf("Goroutine leak detected: baseline=%d final=%d (delta=%+d)", baselineGoroutines, finalGoroutines, finalGoroutines-baselineGoroutines),
		})
	}
	if !ok {
		findings = append(findings, report.Finding{
			Kind:    report.KindLinearizability,
			Repo:    "cluster",
			Package: nodesCSV,
			Summary: fmt.Sprintf("Linearizability violation detected under seed %d (%d ops)", seed, totalOps),
		})
	}

	return &report.ClusterSummary{
		Enabled:           true,
		Seed:              seed,
		Waves:             waves,
		CallsPerWave:      calls,
		InvitesSent:       stats.InvitesSent.Load(),
		Responses2xx:      stats.Responses2xx.Load(),
		CancelsSent:       stats.CancelsSent.Load(),
		ByesSent:          stats.ByesSent.Load(),
		RtpPacketsSent:    stats.RtpPacketsSent.Load(),
		BaselineGoroutine: baselineGoroutines,
		FinalGoroutine:    finalGoroutines,
		Linearizable:      ok,
		LinearizedOps:     totalOps,
	}, findings
}

func runChaosCall(target, did string, wave, idx int, stats *Stats) {
	conn, err := net.DialTimeout("udp", target, 2*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	rtpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: localAddr.IP, Port: 0})
	if err != nil {
		return
	}
	defer rtpConn.Close()
	rtpPort := rtpConn.LocalAddr().(*net.UDPAddr).Port

	callID := fmt.Sprintf("apoc-%d-%d-%s", wave, idx, randHex(6))
	branch := "z9hG4bK" + randHex(8)
	fromTag := randHex(6)
	cseq := 1

	// Chaos profiles:
	// 0: Ultra-fast CANCEL (50us - 2ms after INVITE)
	// 1: Normal setup -> RTP storm (out-of-order + DTMF + drops) -> abrupt BYE
	// 2: Delayed offer (INVITE without SDP - exercises RFC 3261 §13.3.1)
	// 3: Duplicate INVITE retransmission + empty mid-call re-INVITE
	profile := mrand.IntN(4)

	sdp := buildSDP(localAddr.IP.String(), rtpPort)
	if profile == 2 {
		sdp = ""
	}

	invite := buildSIPRequest("INVITE", target, did, localAddr.String(), branch, callID, fromTag, "", cseq, sdp)
	_, _ = conn.Write([]byte(invite))
	stats.InvitesSent.Add(1)

	if profile == 3 {
		time.Sleep(200 * time.Microsecond)
		_, _ = conn.Write([]byte(invite))
	}

	if profile == 0 {
		time.Sleep(time.Duration(50+mrand.IntN(2000)) * time.Microsecond)
		cancel := buildSIPRequest("CANCEL", target, did, localAddr.String(), branch, callID, fromTag, "", cseq, "")
		_, _ = conn.Write([]byte(cancel))
		stats.CancelsSent.Add(1)
	}

	buf := make([]byte, 4096)
	var toTag string

	for {
		_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		n, err := conn.Read(buf)
		if err != nil {
			stats.ReadTimeouts.Add(1)
			return
		}
		msg := string(buf[:n])
		status := parseStatusCode(msg)
		if tag := extractToTag(msg); tag != "" {
			toTag = tag
		}

		if status >= 100 && status < 200 {
			stats.Responses1xx.Add(1)
			continue
		}

		if status >= 200 && status < 300 {
			stats.Responses2xx.Add(1)
			ackBranch := "z9hG4bK" + randHex(8)
			ackSDP := ""
			if profile == 2 {
				ackSDP = buildSDP(localAddr.IP.String(), rtpPort)
			}
			ack := buildSIPRequest("ACK", target, did, localAddr.String(), ackBranch, callID, fromTag, toTag, cseq, ackSDP)
			_, _ = conn.Write([]byte(ack))

			if remoteRTP := extractRemoteRTP(msg); remoteRTP != nil {
				blastChaosRTP(rtpConn, remoteRTP, stats)
			}

			if profile == 3 {
				cseq++
				reInv := buildSIPRequest("INVITE", target, did, localAddr.String(), "z9hG4bK"+randHex(8), callID, fromTag, toTag, cseq, "")
				_, _ = conn.Write([]byte(reInv))
				time.Sleep(500 * time.Microsecond)
			}

			cseq++
			bye := buildSIPRequest("BYE", target, did, localAddr.String(), "z9hG4bK"+randHex(8), callID, fromTag, toTag, cseq, "")
			_, _ = conn.Write([]byte(bye))
			stats.ByesSent.Add(1)
			return
		}

		if status >= 300 {
			stats.Responses4xx5xx.Add(1)
			ack := buildSIPRequest("ACK", target, did, localAddr.String(), branch, callID, fromTag, toTag, cseq, "")
			_, _ = conn.Write([]byte(ack))
			return
		}
	}
}

func blastChaosRTP(conn *net.UDPConn, dst *net.UDPAddr, stats *Stats) {
	ssrc := mrand.Uint32()
	seq := uint16(mrand.IntN(65535))
	ts := mrand.Uint32()

	payload := make([]byte, 160)
	for i := 0; i < 160; i++ {
		sample := math.Sin(2.0 * math.Pi * 440.0 * float64(i) / 8000.0)
		payload[i] = linearToPCMU(int16(sample * 16000))
	}

	packets := 15 + mrand.IntN(25)
	var savedOutOfOrder []byte

	for p := 0; p < packets; p++ {
		pkt := make([]byte, 12+len(payload))
		pkt[0] = 0x80
		pkt[1] = 0
		if p == 0 {
			pkt[1] |= 0x80
		}
		binary.BigEndian.PutUint16(pkt[2:4], seq)
		binary.BigEndian.PutUint32(pkt[4:8], ts)
		binary.BigEndian.PutUint32(pkt[8:12], ssrc)
		copy(pkt[12:], payload)

		seq++
		ts += 160

		if mrand.IntN(100) < 15 {
			continue
		}

		if mrand.IntN(100) < 20 && savedOutOfOrder == nil {
			savedOutOfOrder = pkt
			continue
		}

		_, _ = conn.WriteToUDP(pkt, dst)
		stats.RtpPacketsSent.Add(1)

		if savedOutOfOrder != nil {
			_, _ = conn.WriteToUDP(savedOutOfOrder, dst)
			stats.RtpPacketsSent.Add(1)
			savedOutOfOrder = nil
		}

		if p == 7 {
			dtmf := make([]byte, 16)
			dtmf[0] = 0x80
			dtmf[1] = 0x80 | 101
			binary.BigEndian.PutUint16(dtmf[2:4], seq)
			binary.BigEndian.PutUint32(dtmf[4:8], ts)
			binary.BigEndian.PutUint32(dtmf[8:12], ssrc)
			dtmf[12] = 5
			dtmf[13] = 10
			binary.BigEndian.PutUint16(dtmf[14:16], 1600)
			seq++
			_, _ = conn.WriteToUDP(dtmf, dst)
			stats.RtpPacketsSent.Add(1)
		}

		time.Sleep(time.Duration(1+mrand.IntN(8)) * time.Millisecond)
	}
}

func buildSIPRequest(method, target, did, localAddr, branch, callID, fromTag, toTag string, cseq int, sdp string) string {
	toHeader := fmt.Sprintf("<sip:%s@%s>", did, target)
	if toTag != "" {
		toHeader += ";tag=" + toTag
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s sip:%s@%s SIP/2.0\r\n", method, did, target)
	fmt.Fprintf(&sb, "Via: SIP/2.0/UDP %s;branch=%s;rport\r\n", localAddr, branch)
	fmt.Fprintf(&sb, "Max-Forwards: 70\r\n")
	fmt.Fprintf(&sb, "From: <sip:chaos@%s>;tag=%s\r\n", localAddr, fromTag)
	fmt.Fprintf(&sb, "To: %s\r\n", toHeader)
	fmt.Fprintf(&sb, "Call-ID: %s\r\n", callID)
	fmt.Fprintf(&sb, "CSeq: %d %s\r\n", cseq, method)
	fmt.Fprintf(&sb, "Contact: <sip:chaos@%s>\r\n", localAddr)
	if sdp != "" {
		fmt.Fprintf(&sb, "Content-Type: application/sdp\r\n")
		fmt.Fprintf(&sb, "Content-Length: %d\r\n\r\n%s", len(sdp), sdp)
	} else {
		fmt.Fprintf(&sb, "Content-Length: 0\r\n\r\n")
	}
	return sb.String()
}

func buildSDP(ip string, rtpPort int) string {
	return fmt.Sprintf(
		"v=0\r\no=- 12345 12345 IN IP4 %s\r\ns=lk-apocalypse\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\na=sendrecv\r\n",
		ip, ip, rtpPort,
	)
}

func parseStatusCode(msg string) int {
	lines := strings.SplitN(msg, "\r\n", 2)
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 && strings.HasPrefix(parts[0], "SIP/2.0") {
		code, _ := strconv.Atoi(parts[1])
		return code
	}
	return 0
}

var toTagRe = regexp.MustCompile(`(?i)\nTo:[^\r\n]*;tag=([^\s;\r\n]+)`)

func extractToTag(msg string) string {
	m := toTagRe.FindStringSubmatch(msg)
	if len(m) > 1 {
		return m[1]
	}
	return ""
}

var connIPRe = regexp.MustCompile(`c=IN IP4 ([0-9.]+)`)
var mediaPortRe = regexp.MustCompile(`m=audio ([0-9]+)`)

func extractRemoteRTP(msg string) *net.UDPAddr {
	ipM := connIPRe.FindStringSubmatch(msg)
	portM := mediaPortRe.FindStringSubmatch(msg)
	if len(ipM) > 1 && len(portM) > 1 {
		port, _ := strconv.Atoi(portM[1])
		ip := net.ParseIP(ipM[1])
		if ip != nil && ip.IsPrivate() {
			ip = net.ParseIP("127.0.0.1")
		}
		return &net.UDPAddr{IP: ip, Port: port}
	}
	return nil
}

func provisionSIPCluster(httpURL, apiKey, apiSecret, did string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sipClient := lksdk.NewSIPClient(httpURL, apiKey, apiSecret)
	trunk, err := sipClient.CreateSIPInboundTrunk(ctx, &livekit.CreateSIPInboundTrunkRequest{
		Trunk: &livekit.SIPInboundTrunkInfo{
			Name:             "apocalypse-chaos-trunk",
			Numbers:          []string{did},
			AllowedAddresses: []string{"0.0.0.0/0"},
		},
	})
	if err != nil {
		fmt.Printf("⚠️  [SIP-SETUP] CreateSIPInboundTrunk: %v\n", err)
		return
	}
	_, err = sipClient.CreateSIPDispatchRule(ctx, &livekit.CreateSIPDispatchRuleRequest{
		TrunkIds: []string{trunk.SipTrunkId},
		Rule: &livekit.SIPDispatchRule{
			Rule: &livekit.SIPDispatchRule_DispatchRuleIndividual{
				DispatchRuleIndividual: &livekit.SIPDispatchRuleIndividual{
					RoomPrefix: "sip-chaos-",
				},
			},
		},
	})
	if err != nil {
		fmt.Printf("⚠️  [SIP-SETUP] CreateSIPDispatchRule: %v\n", err)
		return
	}
	fmt.Printf("📞 [SIP-SETUP] Armed Inbound Trunk (%s) & Dispatch Rule for DID %s\n", trunk.SipTrunkId, did)
}

func fetchGoroutineCount(url string) int {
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

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func linearToPCMU(pcm int16) byte {
	const bias = 0x84
	const clip = 32635
	sign := byte(0)
	if pcm < 0 {
		sign = 0x80
		pcm = -pcm
	}
	if pcm > clip {
		pcm = clip
	}
	pcm += bias
	exp := byte(7)
	for mask := int16(0x4000); (pcm&mask) == 0 && exp > 0; mask >>= 1 {
		exp--
	}
	mantissa := byte((pcm >> (exp + 3)) & 0x0f)
	return ^(sign | (exp << 4) | mantissa)
}

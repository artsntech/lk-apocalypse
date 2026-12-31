# lk-apocalypse

Multi-repository concurrency forensics, race scanner, and SIP/RTP chaos testing suite for LiveKit (`livekit`, `sip`, `ingress`, `egress`).

## Modes

### 1. Multi-Repo Race & Panic Audit Suite (`-mode suite`)
Runs `go test -json -race -shuffle=on` across local LiveKit repositories with automatic CGo fallback and writes `report.md` and `report.json` with commit hashes, package matrices, and extracted stack traces.

```bash
go run ./cmd/apocalypse -mode suite -repos ../livekit,../sip,../ingress,../egress -count 2 -workers 4
```

### 2. Live Cluster Chaos & Linearizability (`-mode cluster`)
Simulates concurrent SIP `INVITE`, `CANCEL`, `BYE`, re-`INVITE`, and out-of-order RTP/DTMF storms alongside Toxiproxy fault injection, Porcupine linearizability verification, and `pprof` goroutine leak detection.

```bash
go run ./cmd/apocalypse -mode cluster -calls 500 -waves 5
```

### 3. Full Audit (`-mode all`)
Executes both the repository test audit and the live cluster chaos storm into a single report.

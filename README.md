# lk-apocalypse

Multi-repository concurrency forensics, AST leak scanner, Go fuzzer, hostile network simulator, and SIP/WebRTC chaos suite for LiveKit (`livekit`, `sip`, `ingress`, `egress`, `protocol`, `agents`, `agents-js`).

## Architecture

```text
                       +-----------------------------------+

                       |        lk-apocalypse CLI          |
                       +-----------------------------------+
                                         |
      +------------------+---------------+---------------+------------------+
      v                  v                               v                  v
[Static & AST]    [Dynamic Suite]                 [Hostile Network]   [Live Cluster DST]
- go vet          - go test -race -shuffle=on     - pion/vnet UDP     - SIP/RTP storm
- AST lock/leak   - runtime.Stack leak-hunt         loss & jitter     - Toxiproxy faults
- Go fuzzing      - deterministic -replay         - WebRTC storm      - Porcupine HTML

      |                  |                               |                  |
      +------------------+---------------+---------------+------------------+
                                         v
            [Forensics Output: report.md | report.json | report.html]
```

## Quick Start

```bash
# 1. Static + AST concurrency & resource leak scan across all local LiveKit repos
make vet

# 2. Multi-repo race & panic test suite with Markdown, JSON, and interactive HTML dashboard
make suite

# 3. Deterministic replay of failing/racy targets from a previous report.json
go run ./cmd/apocalypse -replay report.json -count 5

# 4. Full local Docker chaos cluster (Redis + Toxiproxy + LiveKit SFU + SIP)
make cluster-up
make chaos
make cluster-down
```

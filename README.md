# 🔥 LK-Apocalypse (Singularity Edition)

**Adversarial Deterministic Simulation Testing (DST), Formal Verification & Security Oracle Engine for Real-Time Distributed Infrastructure (WebRTC / SIP / SFU / Egress).**

`lk-apocalypse` goes far beyond unit tests and blind fuzzing. In a single command (`make apocalypse`), it orchestrates a hostile multi-node cluster (`2x LiveKit SFU`, `LiveKit SIP`, `LiveKit Egress`, `Redis`, `Toxiproxy 2.13.0`, and an internal `Canary Metadata Honeypot`), injects deterministic network partitions, mutates live WebRTC/DTLS/RTP/Opus/VP8 bitstreams, verifies mathematical linearizability via **Porcupine**, exports **TLA+** safety invariants, and runs **Zeller's `ddmin` Delta Debugging** to emit standalone, zero-dependency Go reproducers for every discovered vulnerability.

---

## 🏗️ Architecture Overview

```text
+-----------------------------------------------------------------------------------+

|                         LK-APOCALYPSE ORCHESTRATOR (Go)                          |
|  AST Scanner | -race Suite | Stateful DTLS/ICE & Codec Fuzzer | ddmin Minimizer   |
+---------+--------------------+-------------------------+--------------------------+

          |                    |                         |
          v                    v                         v
+-------------------+  +---------------+  +-----------------------------------------+

|  HOSTILE MESH     |  | SECURITY &    |  | FORENSIC & FORMAL ARTIFACTS             |
|                   |  | DST ORACLES   |  |                                         |
| - LiveKit Node 1  |  |               |  | - report.html (Interactive Dashboard)   |
| - LiveKit Node 2  |  | - Porcupine   |  | - report.md / report.json               |
| - LiveKit SIP     |  | - Canary Leak |  | - porcupine-trace.html                  |
| - LiveKit Egress  |  | - Zombie Perm |  | - livekit_invariant.tla (TLA+ Spec)     |
| - Toxiproxy 2.13  |  | - Egress SSRF |  | - reproducers/repro_XX_*.go (PoCs)      |
| - Canary Metadata |  | - Black Swan  |  |                                         |
+-------------------+  +---------------+  +-----------------------------------------+
```

---

## 🛡️ Core Capabilities & Attack Vectors

### 1. Multi-Repo Static, AST & Runtime Leak Forensics (`vet` & `suite`)
- **AST Leak Scanner:** Detects `time.After()` inside loops (heap timer retention), `time.NewTicker()` without `Stop()`, unclosed HTTP response bodies, and `go vet` `unsafe.Pointer` misuse across `livekit`, `sip`, `protocol`, `ingress`, and `egress`.
- **Goroutine & OS Socket Watchdog:** Injects `TestMain(runtime.Stack)` instrumentation and polls `/proc/self/fd` + `pprof/heap` + `pprof/goroutine` to catch orphan goroutines, native CGo/SCTP memory leaks, and leaked UDP sockets.

### 2. Multi-Tenant & Control-Plane Security Oracles (`security`)
- **Toxic Canary Cross-Room Leak (`ToxicCanaryCrossRoomOracle`):** Transmits cryptographic canary signatures over RTP and DataChannels in *Room A* while bombarding *Room B* with join/leave churn; flags `CRITICAL` if a single byte crosses tenant boundaries.
- **Zombie Permission Revocation (`ZombiePermissionRevocationOracle`):** Revokes `CanPublish` / `CanPublishData` via `RoomServiceClient.UpdateParticipant` mid-flood and measures exact millisecond enforcement latency.
- **Adversarial JWT Smuggling (`BlackSwan`):** Probes null-byte room claims (`public-lobby\x00vault-secret`) and unsigned `alg: none` tokens.
- **Egress Sandbox Escape & SSRF (`RunEgressSSRFAudit`):** Fires `StartWebEgress` jobs with HTTP `302`/`307` redirect chains targeting internal cloud metadata (`169.254.169.254` / `canary-metadata`), internal Redis (`toxiproxy:16381`), and `file:///etc/passwd`.

### 3. Distributed Systems & Protocol Chaos (`cluster`, `fuzz`, `hypernova`)
- **Dual-Node SFU Mesh Split-Brain:** Connects publishers to *Node 1 (`:7880`)* and subscribers to *Node 2 (`:7890`)* over inter-node relay, partitions Redis via Toxiproxy during `DeleteRoom` / `RemoveParticipant`, and verifies zero phantom ghost participants or post-deletion packet leaks.
- **Porcupine Linearizability:** Mathematically verifies concurrent distributed room/participant state operations against a linearizable specification.
- **Stateful DTLS/ICE & Native Codec Bitstream Fuzzer:** Injects corrupted DTLS 1.2 `ClientHello` records, malformed STUN attributes, 32-bit RTP timestamp wrap-arounds, RFC 8285 header extension overflows, malformed Opus TOC frames, and `65535x65535` VP8 keyframe bombs, while auditing UDP DDoS amplification ratios.

### 4. Auto-Minimizer (`ddmin`) & Standalone PoC Generator (`triage`)
- Automatically reduces failing test suites via **Delta Debugging (`ddmin`)** and generates standalone, copy-pasteable Go reproducers (`reproducers/repro_01_<kind>.go`) runnable with `go run`.

---

## 🚀 Quick Start

### Run the Full Singularity Pipeline (Local Docker)
```bash
make cluster-up
make apocalypse
make cluster-down
```

### Individual Execution Modes

| Command / Flag | Description |
| :--- | :--- |
| `make vet` | Multi-repo `go vet` + AST timer/ticker/HTTP body leak audit |
| `make suite` | Concurrent `-race -shuffle=on` test suite + orphan goroutine detection |
| `make fuzz` | Native Go fuzzers + Stateful DTLS/ICE & Opus/VP8 bitstream mutators |
| `make vnet` | `pion/vnet` hostile UDP packet loss, jitter & reordering simulation |
| `./lk-apocalypse -mode cluster` | Live SIP/RTP storm (`9,600+ INVITEs`) + Toxiproxy Redis faults + Porcupine |
| `./lk-apocalypse -mode security` | Canary isolation, Zombie permissions, Egress SSRF, Black Swan & Hypernova |
| `./lk-apocalypse -replay report.json` | Deterministic replay + `ddmin` test case reduction |

---

## 📊 Automated CI/CD (GitHub Actions)
Every push to `main` automatically spins up the full 8-container hostile cluster (`Redis`, `Toxiproxy 2.13.0`, `Canary Metadata Honeypot`, `2x LiveKit SFU`, `LiveKit SIP`, `LiveKit Egress`), installs CGo audio/media headers (`libopus`, `libsoxr`, `glib`), runs the full Singularity suite, and uploads:
- `report.html` (Interactive Forensics Dashboard)
- `porcupine-trace.html` (Linearizability Visualization)
- `livekit_invariant.tla` (TLA+ Formal Safety Specification)
- `reproducers/` (Minimized Go PoC Scripts)

---

## 🎯 Multi-Target Mode (Audit Any Go Repository)

While `lk-apocalypse` defaults to the LiveKit ecosystem, you can point its AST leak scanner, `-race -shuffle=on` test suite, native Go fuzzer, and UDP amplification auditor at **any Go project** using a YAML profile (`targets.example.yaml`):

```bash
cp targets.example.yaml my-target.yaml
./lk-apocalypse -target-config my-target.yaml -mode vet
./lk-apocalypse -target-config my-target.yaml -mode suite -race=true -shuffle=on
./lk-apocalypse -target-config my-target.yaml -mode fuzz -fuzz-time 30s
./lk-apocalypse -target-config my-target.yaml -mode security
```

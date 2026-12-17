# lk-apocalypse

High-concurrency SIP chaos & race stress-testing harness for LiveKit SIP and LiveKit Server.

Simulates concurrent bursts of SIP `INVITE`, `CANCEL`, and `BYE` signaling transactions while auditing runtime goroutine deltas via `pprof` and exposing concurrency bugs under Go's `-race` detector.

## Issues Uncovered
- **livekit/sip#1047**: Data race on incoming `INVITE` `To` header between `callManager.newInbound` and `sipgo`'s `ServerTx` automatic `100 Trying` timer, plus an SDK participant goroutine leak (`*dataTrackSender.run`) when `Room.Connect` fails.
- **livekit/livekit#5368**: Data race on `PCTransport.signalStateCheckTimer` between `PCTransport.Close` and `setupSignalStateCheckTimer`'s `time.AfterFunc` callback.

## Usage
```bash
# 1. Provision SIP inbound trunk & dispatch rule
go run ./cmd/setup

# 2. Launch concurrent SIP signaling storm + pprof goroutine audit
go run ./cmd/apocalypse -calls 500 -waves 5
```
- **livekit/media-sdk (pinned in livekit/sip)**: Deadlock in `Mixer.mixOnce` (`mixer/mixer.go:229`) when `Mixer.Stop` exits `writer()` while `outchan` is full, leaving `Mixer.start` blocked indefinitely (subsequently fixed upstream in `livekit/media-sdk` `main`).

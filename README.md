# lk-apocalypse

Multi-repo concurrency scanner and chaos suite for LiveKit.

## Modes
- `-mode suite`: Multi-repo `-race -shuffle=on` and polyglot test runner.
- `-mode vet`: `go vet` and AST deadlock/leak audit.
- `-mode leak-hunt`: Dynamic `runtime.Stack` orphan goroutine detector.
- `-mode fuzz`: Automated `Fuzz*` target discovery and runner.
- `-mode webrtc-storm`: Live WebRTC client thrashing, abrupt drops, and `pprof` leak audit.
- `-mode cluster`: SIP/RTP storm with Toxiproxy and Porcupine linearizability (`porcupine-trace.html`).
- `-mode all`: Full static, dynamic, and cluster audit.

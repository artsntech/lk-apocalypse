# lk-apocalypse

Multi-repository concurrency forensics, AST leak scanner, Go fuzzer, and SIP/RTP chaos suite for LiveKit (`livekit`, `sip`, `ingress`, `egress`, `protocol`, `agents`, `agents-js`).

## Modes

- `-mode suite`: Runs `go test -json -race -shuffle=on` across Go repos (plus `pytest` / `pnpm test` on Python/Node repos) with automatic CGo fallback and writes `report.md` and `report.json`.
- `-mode vet`: Runs `go vet`, `staticcheck` (if installed), and an AST concurrency scanner (`AST_DEADLOCK_RETURN`, `AST_TICKER_LEAK`, `AST_TIME_AFTER_LOOP`, `AST_HTTP_BODY_LEAK`).
- `-mode leak-hunt`: Temporarily injects a `TestMain` `runtime.Stack` leak detector into Go packages to catch orphan goroutines surviving passing unit tests.
- `-mode fuzz`: Auto-discovers `Fuzz*` targets across repositories and runs `go test -fuzz` on each.
- `-mode cluster`: Executes concurrent SIP/RTP chaos waves alongside Toxiproxy fault injection, Porcupine linearizability verification (`porcupine-trace.html`), and `pprof` leak auditing.
- `-mode all`: Runs every static, dynamic, fuzz, leak-hunt, and cluster check into a single report.

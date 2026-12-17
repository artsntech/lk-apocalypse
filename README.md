lk-apocalypse
=============

SIP chaos and race stress-testing tool for LiveKit.

Usage
-----
1. go run ./cmd/setup
2. go run ./cmd/apocalypse -calls 500 -waves 5

Findings
--------
- livekit/sip PR 1047: INVITE To header data race and Room.Connect SDK goroutine leak
- livekit/livekit PR 5368: PCTransport signalStateCheckTimer data race
- livekit/media-sdk: Mixer.mixOnce shutdown deadlock in pinned version

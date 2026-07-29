# ADR-M1-010: LiveKit Voice Integration

- Status: Accepted
- Date: 2026-07-29
- Scope: Milestone 1 voice boundary and later remote voice
- Runtime activation: Deferred; local push-to-talk remains first
- Supersedes: none

## Context

LiveKit provides WebRTC rooms, realtime media transport, voice-agent sessions,
turn detection, interruption handling, and replaceable STT/LLM/TTS pipeline
components. Those capabilities are relevant to a future remote JARVIS client.

The current Milestone 1 product is a Windows-first, local-first private alpha.
Its required first voice path is local push-to-talk (PTT), not a network room.
There is no Android project or other remote client in the repository, and
Android is excluded from the current Milestone 1 implementation plan. Adding
LiveKit before a complete local voice turn exists would add credentials,
networking, media-routing, retention, deployment, and failure modes without a
current consumer.

## Current implementation

As of this ADR:

- The desktop contains native microphone capture for 16 kHz, mono, 16-bit PCM
  WAV audio, bounded to 60 seconds and 8 MiB.
- `IVoiceInteractionService` defines desktop-facing capture, transcription,
  submission, speech, interruption, and cancellation operations.
- `MainWindow` composes `UnconfiguredVoiceInteractionService`; therefore capture,
  secure backend hosting, transcription, chat, and playback are not connected
  end to end.
- The backend validates bounded WAV input and exposes authenticated
  `POST /api/v1/voice/transcriptions`.
- The backend has a provider-neutral `TranscriptionAdapter`, a serialized
  `VoiceTranscriptionService`, and only a deterministic test adapter.
- There is no Whisper runtime, TTS implementation, VAD, turn detector, streaming
  transport, LiveKit dependency, LiveKit server, LiveKit Cloud project, token
  issuer, Android client, or remote voice policy capability.

This ADR does not describe LiveKit as installed or active.

## Decision drivers

- Complete and harden the required local PTT route first.
- Keep STT, TTS, turn detection, session lifecycle, and transport replaceable.
- Avoid coupling JARVIS policy and agent orchestration to LiveKit Agents.
- Require a real remote-client need and measured network evidence before
  introducing WebRTC infrastructure.
- Keep audio ephemeral and minimize credentials, metadata, and permissions.

## Options considered

### Option A: Compose LiveKit Agents as the voice orchestrator now

This offers a ready voice pipeline but would replace or duplicate JARVIS
orchestration before the local path is complete and would introduce an unused
network dependency.

### Option B: Define provider-neutral seams and defer a LiveKit adapter

JARVIS owns the voice contracts and local PTT composition. LiveKit may later
implement the remote transport/session port after explicit activation gates.

### Option C: Reject LiveKit permanently

This minimizes scope now but would force a later remote client to design
realtime transport without an evaluated reference.

## Decision

JARVIS adopts **Option B**.

The backend voice boundary will be expanded with JARVIS-owned interfaces for:

- `VoiceSession`: lifecycle, participant identity, cancellation, and state;
- `VoiceTransport`: inbound/outbound audio frames and bounded control events;
- `SpeechToText`: batch or streaming normalized transcript events;
- `TextToSpeech`: cancellable audio output;
- `TurnDetector`: start, end, confidence, and interruption events; and
- `VoiceMetrics`: timing, reconnect, loss, and error evidence without content.

The current `TranscriptionAdapter` remains a valid batch STT implementation
behind the new boundary. Local PTT uses an in-process/local-loopback transport
implementation and remains the default. A future LiveKit adapter may implement
remote `VoiceTransport` and selected session behavior, but LiveKit does not own
JARVIS policy, chat/tool execution, durable state, or approval.

No LiveKit package, service, project, credential, or network call is authorized
for current runtime composition.

## Local-first composition

The first supported production voice flow is:

```text
WinUI hold-to-talk
-> bounded in-memory PCM/WAV capture
-> pinned, authenticated loopback backend
-> local STT adapter
-> visible transcript preview and correction
-> Policy Gateway
-> chat adapter
-> cancellable TTS adapter
-> local playback
```

- Audio remains in memory and is discarded after completion or cancellation.
- Starting PTT while speech is playing cancels playback before capture.
- Escape, Lockdown, window close, or backend loss cancels the whole turn.
- Low-confidence transcription requires manual confirmation.
- Local voice continues to work when LiveKit, the internet, or a remote client
  is unavailable.

## LiveKit adapter constraints

If later activated:

- LiveKit is a transport/session adapter, not a JARVIS agent framework.
- JARVIS issues room-scoped participant identity from the backend only.
- The API secret never reaches a desktop or mobile client.
- Join tokens have a maximum initial TTL of 60 seconds, name one room and one
  participant, and grant only the required publish/subscribe operations.
- A user token may publish microphone audio only. It receives no room-admin,
  room-create, room-list, recording, ingress, egress, SIP, or metadata-update
  permission.
- Data-channel publishing is disabled unless a separately reviewed control
  message requires it.
- Media and data E2EE are mandatory for private audio. JARVIS generates and
  distributes room keys through its own authenticated channel; LiveKit does not
  transport or persist those keys.
- Recording, egress, transcripts, analytics containing content, and provider
  inference are disabled by default.
- Room names and participant metadata are random, short-lived identifiers and
  contain no user name, Quest title, transcript, or project path.
- Every remote turn still enters the Policy Gateway using an explicit remote
  voice capability. Remote audio is not treated as trusted because WebRTC
  authenticated it.

## Exact activation boundaries

### Boundary 0: Contract work

Provider-neutral interfaces, deterministic doubles, and local implementations
may be added without LiveKit. No `livekit-*` dependency or endpoint is allowed.

### Boundary 1: Local PTT release

Local PTT may become available only after all of these pass on the approved
Windows 11 PC:

1. 100 consecutive end-to-end PTT turns complete without an unhandled error.
2. Cancellation is verified at capture, transcription, chat, and playback in 20
   injected cancellations per stage.
3. Ten seconds of audio reaches a final local transcript in a median of at most
   five seconds, matching the Milestone 1 plan.
4. STT adds no more than 2 GiB resident memory.
5. Database, WAL, operational logs, audit evidence, and crash dumps contain zero
   audio or transcript canary matches.
6. Lockdown and process exit stop capture and playback within two seconds in all
   20 trials.

This boundary does not activate LiveKit.

### Boundary 2: LiveKit staging experiment

A staging-only LiveKit adapter may be implemented only when:

1. A remote client is in an approved milestone and has its own threat model.
   The current absence of Android means this condition is false.
2. Boundary 1 passes and local PTT remains the default and fallback.
3. The owner approves either a named LiveKit Cloud region and data-processing
   terms or a reviewed self-hosted topology, including TLS, TURN, firewall,
   patching, retention, and operating responsibility.
4. Exact SDK/server versions and hashes are pinned and their SBOM has no
   unresolved critical or high finding.
5. Token, E2EE-key distribution, revocation, and Lockdown tests pass before any
   human audio is used.
6. Only synthetic or explicitly consented non-sensitive audio is used in
   staging.

### Boundary 3: Remote production opt-in

Remote LiveKit voice remains disabled unless one pinned candidate passes:

- 100 scripted staging sessions with at least 99% successful joins;
- p95 join-to-first-media time of at most 1.5 seconds;
- p95 interruption-to-output-silence time of at most 500 milliseconds;
- at least 95% recovery within five seconds after an injected five-second
  network outage;
- zero cross-room media, identity, replay, or permission violations;
- zero unapproved recording, transcript retention, or content-bearing telemetry;
- a seven-day soak with no unresolved severity-high incident; and
- an explicit per-installation user opt-in and a new ADR amendment approving the
  deployment target.

Failure of any condition leaves LiveKit disabled. JARVIS never switches to it
automatically because the local adapter is busy or unavailable.

## Rejected alternatives

- **LiveKit for local PTT:** rejected because loopback batch audio does not need
  a WebRTC room.
- **LiveKit Agents as the main orchestrator:** rejected because policy, tools,
  chat, and durable work remain JARVIS responsibilities.
- **LiveKit Cloud by default:** rejected until region, retention, cost, contract,
  and privacy evidence is approved.
- **Self-host immediately:** rejected because it creates TLS, TURN, firewall,
  scaling, and patching obligations without a remote client.
- **Long-lived or broad room tokens:** rejected because initial-connection
  expiry does not terminate an established session and self-hosted revocation
  differs from LiveKit Cloud.
- **Transport encryption without E2EE:** rejected for private remote audio.

## Security impact

The current decision adds no executable attack surface. A later activation would
add a public or hosted media boundary, JWTs, WebRTC/TURN connectivity, E2EE key
distribution, denial-of-service exposure, and a new supply chain.

Controls include least-privilege short-lived tokens, E2EE, content-free
identifiers and telemetry, backend-only secrets, explicit policy capabilities,
bounded sessions, cancellation, rate limits, and local fallback. Audio and
transcripts remain forbidden in logs and are not retained merely because a
transport can record them.

## Migration plan

1. Complete the local `IVoiceInteractionService` composition.
2. Add framework-neutral streaming/session contracts beside the existing batch
   `TranscriptionAdapter`.
3. Wrap local capture, STT, TTS, and playback behind those contracts.
4. Add deterministic frame, loss, delay, reconnect, and interruption doubles.
5. When Boundary 2 becomes true, implement LiveKit in an isolated adapter
   package with no domain-to-SDK imports.
6. Enable it only through an explicit remote-voice configuration and policy
   capability.

No existing local API route or desktop service is removed by this migration.

## Rollback plan

- Disable remote voice configuration and token issuance.
- Stop creating rooms and disconnect active remote participants.
- Revoke or expire issued credentials and destroy in-memory E2EE keys.
- Remove the LiveKit adapter package while retaining provider-neutral contracts.
- Route desktop use to the local PTT adapter.
- Preserve content-free incident and audit evidence; delete ephemeral media.

Rollback does not silently replay a remote turn locally.

## Test plan

- Contract tests for local and future LiveKit transport adapters.
- Exact frame-format, ordering, duplicate, delay, loss, and backpressure tests.
- Token tests for wrong room, wrong identity, expiry, replay, and every forbidden
  grant.
- E2EE tests for missing, wrong, rotated, and leaked keys.
- Cross-room and participant-spoofing tests.
- Network impairment tests for UDP loss, TCP/TURN fallback, disconnect, and
  reconnect.
- Barge-in and cancellation tests during STT, chat, tool wait, TTS, and playback.
- Lockdown tests that stop media and invalidate local authorization.
- Privacy canary scans of logs, SARIF/artifacts, caches, database files, WAL, and
  crash output.
- Comparative latency and completion metrics against local PTT.

## Consequences

### Positive

- Local voice can ship without remote infrastructure.
- Future Android or remote clients get a defined, replaceable transport seam.
- LiveKit-specific behavior remains testable and removable.

### Costs and limitations

- JARVIS must own its voice-session contracts and local composition.
- Remote realtime features are deliberately unavailable in Milestone 1.
- E2EE key distribution and deployment operations require separate work before
  a remote experiment.

## Official sources and version baseline

Sources were checked on 2026-07-29.

- [LiveKit Agents introduction](https://docs.livekit.io/agents/) describes its
  realtime WebRTC agent architecture and provider plugins.
- [LiveKit pipeline types](https://docs.livekit.io/agents/models/pipelines/)
  documents replaceable STT-LLM-TTS, realtime, and half-cascade pipelines.
- [LiveKit AgentSession](https://docs.livekit.io/agents/logic/sessions/) documents
  lifecycle, turn, interruption, and observability behavior.
- [LiveKit turns](https://docs.livekit.io/agents/logic/turns/) documents turn
  detection and interruption strategies.
- [LiveKit tokens and grants](https://docs.livekit.io/home/server/generating-tokens)
  documents JWT room identity, permissions, and expiry.
- [LiveKit encryption](https://docs.livekit.io/transport/encryption/) documents
  media/data E2EE and states that applications own key distribution.
- [LiveKit self-hosting](https://docs.livekit.io/transport/self-hosting/) and
  [deployment](https://docs.livekit.io/transport/self-hosting/deployment/)
  document TLS, TURN, firewall, and operating requirements.
- [livekit-agents on PyPI](https://pypi.org/project/livekit-agents/) listed
  1.6.6, released 2026-07-18, as the current stable Python package.

Version 1.6.6 is an evaluation baseline only. No LiveKit version is approved for
the current manifests; a later adapter must re-evaluate and exactly pin the
chosen SDK and server.

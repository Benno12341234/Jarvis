# ADR-M1-011: NVIDIA Voice Adapter Strategy

- Status: Accepted
- Date: 2026-07-29
- Scope: Optional voice-provider evaluation
- Runtime activation: Inactive
- Supersedes: none

## Context

NVIDIA Riva and NVIDIA Speech NIM expose accelerated automatic speech
recognition (ASR) and text-to-speech (TTS) services. They can be consumed through
gRPC/HTTP/WebSocket clients, and LiveKit publishes an NVIDIA Riva voice plugin.
These products are useful references for a provider-neutral voice architecture
and may become an optional adapter when suitable infrastructure exists.

The approved JARVIS PC has no suitable NVIDIA GPU. Current NVIDIA ASR NIM
documentation requires a supported NVIDIA GPU with compute capability 8.0 or
higher and at least 16 GiB of VRAM for the documented x86 service. Deploying a
local server now is therefore not feasible. Using a hosted NVIDIA endpoint would
instead create a new cloud-audio boundary, credential, cost, retention, and
network dependency that has not been approved.

## Current implementation

As of this ADR:

- JARVIS has a provider-neutral batch `TranscriptionAdapter`.
- The only composed backend implementation is deterministic and network-free.
- Native microphone capture exists but is not composed into `MainWindow`.
- There is no production STT, TTS, streaming voice session, NVIDIA client,
  NVIDIA container, NGC credential, NVIDIA API key, CUDA runtime, supported GPU,
  LiveKit NVIDIA plugin, or approved remote NVIDIA endpoint.
- No hardware or corpus benchmark comparing NVIDIA voice with the future local
  baseline has been run.

This ADR does not claim that an NVIDIA adapter exists.

## Decision drivers

- Do not make unusable hardware a required dependency.
- Preserve the local PTT path and provider-neutral voice contracts.
- Separate client compatibility from local model hosting.
- Require measurable quality or latency benefit before sending audio to a new
  service.
- Keep NVIDIA credentials, licensing, and infrastructure outside the default
  installation.

## Options considered

### Option A: Require local NVIDIA Riva/Speech NIM

This could provide accelerated streaming ASR/TTS but cannot run on the approved
PC and would require supported GPU, drivers, Linux/WSL, containers, NGC access,
and potentially NVIDIA AI Enterprise licensing.

### Option B: Use NVIDIA cloud services as the default voice provider

This avoids local GPU requirements but moves private audio across a new cloud
boundary and makes local voice depend on network and provider availability.

### Option C: Treat NVIDIA as a reference and optional adapter

Keep JARVIS contracts provider-neutral. Add an NVIDIA client only after a
supported local/remote endpoint and the activation evidence exist.

### Option D: Exclude NVIDIA permanently

This minimizes present scope but prevents a controlled future comparison when
supported infrastructure becomes available.

## Decision

JARVIS adopts **Option C**.

NVIDIA documentation and APIs may inform the STT/TTS adapter contracts. An
NVIDIA adapter is optional and disabled by default. It is never required for
local PTT, never selected merely because an NVIDIA-branded device is detected,
and never installed in the base backend dependency set.

The adapter, if implemented, consumes the same normalized JARVIS contracts as
other providers:

- bounded PCM/audio request or stream;
- normalized partial and final transcript events;
- explicit language and model metadata;
- cancellable TTS audio stream;
- readiness, health, timeout, and backpressure signals; and
- content-free latency and resource metrics.

NVIDIA does not own microphone capture, turn authorization, transcript
confirmation, chat/tool execution, durable state, or playback policy.

## Deployment modes

### Local/self-hosted NVIDIA service

The NVIDIA server is a separate, explicitly managed dependency. JARVIS connects
through a narrow authenticated adapter. The server is not bundled into the
desktop process, and JARVIS does not automatically install drivers, WSL,
Podman/Docker, CUDA, NGC content, or licenses.

### Approved remote NVIDIA service

Remote use is a cloud-provider integration. Audio may leave the PC only after
the Policy Gateway authorizes the exact provider and operation. API keys stay in
Windows Credential Manager and are resolved only inside the backend adapter.
Endpoint, certificate validation, region, retention, training use, deletion,
cost ceiling, and incident contacts must be recorded before testing human audio.

## Adapter constraints

- The adapter has explicit connection, request, stream, and total deadlines.
- It validates TLS and an allowlisted endpoint; plaintext gRPC/HTTP is forbidden
  outside an isolated synthetic local test.
- It sends only the audio needed for the current turn.
- Audio, transcripts, voice prompts, API keys, and raw provider errors are not
  logged.
- A cancellation closes the provider stream and discards late results.
- Model, language, mode, and provider versions are recorded as metadata, not
  inferred from response text.
- Provider confidence cannot authorize a tool or skip JARVIS manual confirmation.
- Failure is visible. It does not cause an automatic fallback that resends the
  same private audio to another cloud provider.
- The local adapter remains available independently.

## Exact activation boundaries

### Boundary 0: Reference use

Documentation and provider-neutral contract design are allowed. No NVIDIA
package, image, key, service, endpoint, or model download is authorized.

### Boundary 1A: Self-hosted experiment

A local/self-hosted experiment may start only when all conditions are met:

1. The target hardware appears in the current official support matrix.
2. For the current ASR NIM baseline it has compute capability at least 8.0 and
   at least 16 GiB VRAM; a selected TTS profile separately fits measured VRAM.
3. The target OS, driver, container runtime, model, and WSL support combination
   is explicitly supported. On the documented Windows path this includes
   Windows 11 23H2 or later, driver 570 or later, Ubuntu 24.04 under WSL2, and a
   model marked WSL2-compatible.
4. Required NVIDIA/NGC licensing and image access are approved.
5. Exact container digests, client versions, model IDs, and model artifacts are
   pinned and included in an SBOM.
6. The service runs on an approved host and network boundary with authenticated
   encrypted transport.

The approved PC currently fails conditions 1 and 2, so Boundary 1A is closed.

### Boundary 1B: Remote experiment

A remote experiment may start only when:

1. the exact service, region, data-processing terms, retention, deletion,
   training use, cost limit, and credential owner are approved;
2. a dedicated backend capability defaults to deny;
3. provider keys are provisioned outside the repository and client;
4. synthetic-only connectivity, cancellation, timeout, and privacy tests pass;
5. the adapter and all transitive dependencies are exactly pinned with no
   unresolved critical or high finding; and
6. the owner explicitly enables the endpoint for the experiment.

### Boundary 2: Optional user activation

Whether self-hosted or remote, an NVIDIA adapter may be offered as an opt-in only
after a fixed comparison against the approved local baseline:

- at least 200 non-sensitive, consented fixture utterances covering German,
  English, mixed German/English, silence, noise, numbers, and commands;
- either at least 10% relative word-error-rate improvement with no p95 latency
  regression over 20%, or at least 20% p95 latency improvement with no absolute
  word-error-rate regression over one percentage point;
- 100 consecutive streaming or batch turns with at least 99% successful
  completion;
- p95 cancellation-to-stream-close time no greater than 500 milliseconds;
- zero audio/transcript privacy canaries in logs, caches, database, WAL, crash
  artifacts, or provider metadata;
- zero duplicate final transcript or TTS playback after reconnect; and
- no unresolved severity-high incident during a seven-day staging soak.

A model that cannot meet the required German/mixed-language corpus is not
activated even if its English benchmark is better.

### Boundary 3: Default-provider consideration

Making NVIDIA a default requires a new ADR, a supported deployment for every
target installation, offline/failure behavior equivalent to the local default,
and explicit privacy and cost approval. This ADR does not authorize that change.

## Rejected alternatives

- **Bundling CUDA/Riva/NIM with the desktop:** rejected because of size,
  licensing, driver, privilege, and unsupported-hardware constraints.
- **Automatic cloud fallback:** rejected because it would silently change the
  data recipient and cost.
- **LiveKit NVIDIA plugin as the domain interface:** rejected because the voice
  provider must remain usable without LiveKit.
- **Choosing by vendor benchmark alone:** rejected because target-PC latency,
  German/mixed-language accuracy, cancellation, and privacy must be measured.
- **Using an unpinned `latest` image or model:** rejected because voice behavior
  and supply-chain evidence would not be reproducible.

## Security impact

The immediate decision adds no runtime attack surface. A later adapter would add
native/container dependencies or a cloud credential and would process highly
sensitive audio.

Key risks are endpoint impersonation, credential theft, unapproved retention,
cross-request audio, late results after cancellation, container supply-chain
compromise, driver/kernel exposure, model changes, and denial of service.
Controls are exact pins/digests, TLS and endpoint allowlisting, backend-only
credentials, bounded audio, stream isolation, explicit policy capabilities,
privacy canaries, and local fallback.

No NVIDIA API key, NGC key, model license, or audio content may be committed or
placed in CI logs.

## Migration plan

1. Complete the provider-neutral local STT/TTS/session contracts.
2. Establish a real local voice baseline and fixed evaluation corpus.
3. Add an isolated NVIDIA client adapter package only after Boundary 1A or 1B.
4. Map provider-specific events to normalized JARVIS results.
5. Run the comparison suite and record exact hardware/service/model versions.
6. Expose the adapter only as an explicit configuration after Boundary 2.

No existing transcript schema or desktop service depends on NVIDIA types.

## Rollback plan

- Disable the NVIDIA provider capability and stop accepting new streams.
- Cancel active requests and discard late provider results.
- Remove in-memory credentials and revoke/rotate provider keys.
- Stop and quarantine a self-hosted container or remove the remote endpoint
  configuration.
- Select the local adapter for future turns.
- Remove the optional client package after retaining content-free audit and
  benchmark evidence.

Rollback never resends failed audio to another provider automatically.

## Test plan

- Contract tests shared by deterministic, local, and NVIDIA adapters.
- Unsupported-hardware and missing-license tests that keep the adapter disabled.
- TLS, wrong-endpoint, expired-key, wrong-key, and permission tests.
- Request size, format, language, timeout, backpressure, and cancellation tests.
- Provider disconnect, unavailable, malformed event, duplicate partial/final,
  delayed final, and reconnect tests.
- Concurrency tests proving streams cannot cross-contaminate.
- Fixed-corpus WER and latency comparisons with recorded model/hardware metadata.
- TTS tests for cancellation, output bounds, and no playback after Lockdown.
- Privacy canary scans of every local artifact and permitted provider metadata.

Hardware-dependent tests are explicitly skipped with a recorded reason when no
supported NVIDIA target is configured; a skip is never counted as activation
evidence.

## Consequences

### Positive

- JARVIS remains usable on the approved non-NVIDIA PC.
- NVIDIA can later be compared without redesigning voice-domain contracts.
- Provider changes remain explicit and reversible.

### Costs and limitations

- No NVIDIA acceleration is available now.
- A future experiment requires hardware/service, licensing, and a substantial
  privacy and quality validation effort.
- NVIDIA-specific features are exposed only if they can be represented safely
  through the neutral contract.

## Official sources and version baseline

Sources were checked on 2026-07-29.

- [NVIDIA ASR NIM support matrix](https://docs.nvidia.com/nim/speech/latest/reference/support-matrix/asr.html)
  states the current compute capability, VRAM, driver, OS, and WSL2/model
  requirements. The page noted ASR NIM 1.8.0 support changes for DGX Spark.
- [NVIDIA Speech NIM prerequisites](https://docs.nvidia.com/nim/speech/latest/get-started/prerequisites.html)
  documents NVIDIA AI Enterprise, GPU, x86_64, Linux/container, driver, and WSL2
  prerequisites.
- [NVIDIA Speech NIM TTS deployment](https://docs.nvidia.com/nim/speech/latest/tts/deploy-tts-model.html)
  documents model-specific containers and gRPC, HTTP, and WebSocket access.
- [NVIDIA Riva support matrix](https://docs.nvidia.com/deeplearning/riva/user-guide/docs/support-matrix/support-matrix.html)
  identified Riva SDK 2.26.0 as the current embedded release and directs x86
  data-center deployments to Speech NIM.
- [LiveKit NVIDIA Riva STT plugin](https://docs.livekit.io/agents/models/stt/plugins/nvidia/)
  documents the optional `livekit-plugins-nvidia` client path and hosted or
  self-hosted Riva endpoints.

These versions are reference baselines, not approved dependencies. A later
experiment must record the exact then-supported server, client, model, container
digest, hardware, driver, and license.

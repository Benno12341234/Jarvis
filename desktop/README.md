# JARVIS Desktop

This directory contains the Windows 11 desktop client for Milestone 1.

## Current vertical slice

- native C# / WinUI 3 application shell
- accessible cyan-blue JARVIS orb
- explicit states for idle, listening, local transcription, thinking, speaking, error, and lockdown
- mouse, touch, Space, and Enter press-and-hold interaction
- Windows reduced-motion preference respected at startup
- clean voice-service interface for later microphone, local Whisper, backend, and TTS integration

The current slice deliberately uses `UnconfiguredVoiceInteractionService`. It does not record,
transcribe, contact a model, or play speech yet. The UI reports that state instead of simulating a
successful voice interaction.

## Toolchain

- .NET 10 SDK
- Windows 11 SDK 10.0.26100 or newer
- Windows App SDK 2.2.0 (stable, centrally pinned)

The target PC currently has only the .NET 6 runtime, so this project cannot be built there until the
approved .NET 10 / WinUI development toolchain is installed.

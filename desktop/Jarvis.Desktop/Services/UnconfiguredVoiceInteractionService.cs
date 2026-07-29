namespace Jarvis.Desktop.Services;

public sealed class UnconfiguredVoiceInteractionService : IVoiceInteractionService
{
    public bool IsAvailable => false;

    public string AvailabilityMessage =>
        "Mikrofon, lokales Whisper und Backend sind in diesem ersten UI-Slice noch nicht verbunden.";

    public Task StartCaptureAsync(CancellationToken cancellationToken) =>
        Task.FromException(new VoiceInteractionUnavailableException(AvailabilityMessage));

    public Task<VoiceTranscription> StopAndTranscribeAsync(CancellationToken cancellationToken) =>
        Task.FromException<VoiceTranscription>(new VoiceInteractionUnavailableException(AvailabilityMessage));

    public Task<AssistantTurn> SubmitAsync(string transcript, CancellationToken cancellationToken) =>
        Task.FromException<AssistantTurn>(new VoiceInteractionUnavailableException(AvailabilityMessage));

    public Task SpeakAsync(string response, CancellationToken cancellationToken) =>
        Task.FromException(new VoiceInteractionUnavailableException(AvailabilityMessage));

    public Task StopSpeakingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task CancelAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}


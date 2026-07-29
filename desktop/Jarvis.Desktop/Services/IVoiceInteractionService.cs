namespace Jarvis.Desktop.Services;

public sealed record VoiceTranscription(
    string Text,
    double Confidence,
    bool RequiresManualConfirmation);

public sealed record AssistantTurn(
    string Text,
    bool SpeakAutomatically);

public interface IVoiceInteractionService
{
    bool IsAvailable { get; }

    string AvailabilityMessage { get; }

    Task StartCaptureAsync(CancellationToken cancellationToken);

    Task<VoiceTranscription> StopAndTranscribeAsync(CancellationToken cancellationToken);

    Task<AssistantTurn> SubmitAsync(string transcript, CancellationToken cancellationToken);

    Task SpeakAsync(string response, CancellationToken cancellationToken);

    Task StopSpeakingAsync(CancellationToken cancellationToken);

    Task CancelAsync(CancellationToken cancellationToken);
}

public sealed class VoiceInteractionUnavailableException : InvalidOperationException
{
    public VoiceInteractionUnavailableException(string message)
        : base(message)
    {
    }
}


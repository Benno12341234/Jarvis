using Jarvis.Desktop.Models;

namespace Jarvis.Desktop.Services.Audio;

public interface IMicrophoneCaptureService : IAsyncDisposable
{
    bool IsRecording { get; }

    Task StartAsync(CancellationToken cancellationToken);

    Task<CapturedAudio> StopAsync(CancellationToken cancellationToken);

    Task CancelAsync(CancellationToken cancellationToken);
}

public class MicrophoneCaptureException : InvalidOperationException
{
    public MicrophoneCaptureException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    public MicrophoneCaptureException(string code, string message, Exception innerException)
        : base(message, innerException)
    {
        Code = code;
    }

    public string Code { get; }
}

public sealed class MicrophoneCaptureAlreadyActiveException : MicrophoneCaptureException
{
    public MicrophoneCaptureAlreadyActiveException()
        : base("microphone.capture_already_active", "Eine Mikrofonaufnahme läuft bereits.")
    {
    }
}

public sealed class MicrophoneCaptureNotActiveException : MicrophoneCaptureException
{
    public MicrophoneCaptureNotActiveException()
        : base("microphone.capture_not_active", "Es läuft keine Mikrofonaufnahme.")
    {
    }
}

public sealed class MicrophoneCapturePermissionDeniedException : MicrophoneCaptureException
{
    public MicrophoneCapturePermissionDeniedException(Exception innerException)
        : base(
            "microphone.permission_denied",
            "Der Zugriff auf das Mikrofon wurde von Windows verweigert.",
            innerException)
    {
    }
}

public sealed class MicrophoneCaptureUnavailableException : MicrophoneCaptureException
{
    public MicrophoneCaptureUnavailableException(Exception innerException)
        : base(
            "microphone.unavailable",
            "Das Mikrofon konnte nicht für die Sprachaufnahme geöffnet werden.",
            innerException)
    {
    }
}

public sealed class MicrophoneCaptureFailedException : MicrophoneCaptureException
{
    public MicrophoneCaptureFailedException(Exception innerException)
        : base(
            "microphone.capture_failed",
            "Die Mikrofonaufnahme konnte nicht sicher abgeschlossen werden.",
            innerException)
    {
    }
}

public sealed class MicrophoneCaptureLimitExceededException : MicrophoneCaptureException
{
    internal MicrophoneCaptureLimitExceededException(string code, string message)
        : base(code, message)
    {
    }

    public static MicrophoneCaptureLimitExceededException Duration() => new(
        "microphone.duration_limit_exceeded",
        "Die maximale Aufnahmedauer von 60 Sekunden wurde erreicht.");

    public static MicrophoneCaptureLimitExceededException Size() => new(
        "microphone.size_limit_exceeded",
        "Die maximale Aufnahmegröße von 8 MiB wurde erreicht.");
}

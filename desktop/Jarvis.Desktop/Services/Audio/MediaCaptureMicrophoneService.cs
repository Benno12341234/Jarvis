using System.Diagnostics;
using System.Runtime.InteropServices;
using Jarvis.Desktop.Models;
using Windows.Media.Capture;
using Windows.Media.MediaProperties;
using Windows.Storage.Streams;

namespace Jarvis.Desktop.Services.Audio;

public sealed class MediaCaptureMicrophoneService : IMicrophoneCaptureService
{
    private const ulong MaximumBytes = 8UL * 1024UL * 1024UL;
    private static readonly TimeSpan MaximumDuration = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan LimitCheckInterval = TimeSpan.FromMilliseconds(200);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CaptureSession? _session;
    private int _isRecording;
    private bool _isDisposed;

    public bool IsRecording => Volatile.Read(ref _isRecording) == 1;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);

            if (_session is not null)
            {
                throw new MicrophoneCaptureAlreadyActiveException();
            }

            var session = await CreateAndStartSessionAsync(cancellationToken).ConfigureAwait(false);
            _session = session;
            Volatile.Write(ref _isRecording, 1);
            session.LimitMonitor = MonitorLimitsAsync(session);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<CapturedAudio> StopAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);

            var session = _session ?? throw new MicrophoneCaptureNotActiveException();
            _session = null;
            Volatile.Write(ref _isRecording, 0);
            session.LimitCancellation.Cancel();

            try
            {
                await StopRecordingAsync(session).ConfigureAwait(false);
                await session.Recording.FinishAsync();

                var duration = session.Stopwatch.Elapsed;
                var limitFailure = session.LimitFailure;

                if (session.Stream.Size > MaximumBytes)
                {
                    limitFailure ??= MicrophoneCaptureLimitExceededException.Size();
                }

                if (limitFailure is not null)
                {
                    throw limitFailure;
                }

                var bytes = await ReadAudioAsync(session.Stream).ConfigureAwait(false);
                return new CapturedAudio(bytes, "audio/wav", duration);
            }
            catch (MicrophoneCaptureException)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new MicrophoneCaptureFailedException(exception);
            }
            finally
            {
                session.Dispose();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task CancelAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);

            var session = _session;
            _session = null;
            Volatile.Write(ref _isRecording, 0);

            if (session is null)
            {
                return;
            }

            session.LimitCancellation.Cancel();

            try
            {
                await StopRecordingAsync(session).ConfigureAwait(false);
                await session.Recording.FinishAsync();
            }
            catch
            {
                // Cancellation is best effort and never promotes discarded audio to a result.
            }
            finally
            {
                session.Dispose();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            var session = _session;
            _session = null;
            Volatile.Write(ref _isRecording, 0);

            if (session is not null)
            {
                session.LimitCancellation.Cancel();

                try
                {
                    await StopRecordingAsync(session).ConfigureAwait(false);
                    await session.Recording.FinishAsync();
                }
                catch
                {
                    // Disposal must still release every native capture resource.
                }
                finally
                {
                    session.Dispose();
                }
            }
        }
        finally
        {
            _gate.Release();
            _gate.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    private static async Task<CaptureSession> CreateAndStartSessionAsync(CancellationToken cancellationToken)
    {
        MediaCapture? capture = null;
        InMemoryRandomAccessStream? stream = null;
        LowLagMediaRecording? recording = null;

        try
        {
            capture = new MediaCapture();
            stream = new InMemoryRandomAccessStream();

            var settings = new MediaCaptureInitializationSettings
            {
                StreamingCaptureMode = StreamingCaptureMode.Audio,
                MediaCategory = MediaCategory.Speech,
            };

            await capture.InitializeAsync(settings).AsTask(cancellationToken).ConfigureAwait(false);

            var profile = MediaEncodingProfile.CreateWav(AudioEncodingQuality.Auto);
            profile.Audio = AudioEncodingProperties.CreatePcm(
                sampleRate: 16_000,
                channelCount: 1,
                bitsPerSample: 16);
            recording = await capture
                .PrepareLowLagRecordToStreamAsync(profile, stream)
                .AsTask(cancellationToken)
                .ConfigureAwait(false);

            await recording.StartAsync().AsTask(cancellationToken).ConfigureAwait(false);
            return new CaptureSession(capture, stream, recording);
        }
        catch (OperationCanceledException)
        {
            await FinishFailedStartAsync(recording).ConfigureAwait(false);
            stream?.Dispose();
            capture?.Dispose();
            throw;
        }
        catch (Exception exception) when (IsAccessDenied(exception))
        {
            await FinishFailedStartAsync(recording).ConfigureAwait(false);
            stream?.Dispose();
            capture?.Dispose();
            throw new MicrophoneCapturePermissionDeniedException(exception);
        }
        catch (Exception exception)
        {
            await FinishFailedStartAsync(recording).ConfigureAwait(false);
            stream?.Dispose();
            capture?.Dispose();
            throw new MicrophoneCaptureUnavailableException(exception);
        }
    }

    private async Task MonitorLimitsAsync(CaptureSession session)
    {
        try
        {
            while (true)
            {
                await Task.Delay(LimitCheckInterval, session.LimitCancellation.Token).ConfigureAwait(false);

                MicrophoneCaptureLimitExceededException? failure = null;
                if (session.Stopwatch.Elapsed >= MaximumDuration)
                {
                    failure = MicrophoneCaptureLimitExceededException.Duration();
                }
                else if (session.Stream.Size >= MaximumBytes)
                {
                    failure = MicrophoneCaptureLimitExceededException.Size();
                }

                if (failure is null)
                {
                    continue;
                }

                await _gate.WaitAsync(session.LimitCancellation.Token).ConfigureAwait(false);
                try
                {
                    if (!ReferenceEquals(_session, session) || session.StopIssued)
                    {
                        return;
                    }

                    session.LimitFailure = failure;
                    await StopRecordingAsync(session).ConfigureAwait(false);
                    Volatile.Write(ref _isRecording, 0);
                    return;
                }
                finally
                {
                    _gate.Release();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception exception)
        {
            await RecordMonitorFailureAsync(session, exception).ConfigureAwait(false);
        }
    }

    private async Task RecordMonitorFailureAsync(CaptureSession session, Exception exception)
    {
        await _gate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (!ReferenceEquals(_session, session))
            {
                return;
            }

            session.LimitFailure = new MicrophoneCaptureFailedException(exception);

            try
            {
                await StopRecordingAsync(session).ConfigureAwait(false);
            }
            catch
            {
                // The deterministic failure above is returned when the caller ends capture.
            }

            Volatile.Write(ref _isRecording, 0);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static async Task StopRecordingAsync(CaptureSession session)
    {
        if (session.StopIssued)
        {
            return;
        }

        session.StopIssued = true;
        await session.Recording.StopAsync();
    }

    private static async Task<byte[]> ReadAudioAsync(InMemoryRandomAccessStream stream)
    {
        var length = stream.Size;
        if (length > MaximumBytes)
        {
            throw MicrophoneCaptureLimitExceededException.Size();
        }

        stream.Seek(0);
        using var input = stream.GetInputStreamAt(0);
        using var reader = new DataReader(input);
        var expectedLength = checked((uint)length);
        var loadedLength = await reader.LoadAsync(expectedLength);

        if (loadedLength != expectedLength)
        {
            throw new IOException("The in-memory audio stream ended unexpectedly.");
        }

        var bytes = new byte[expectedLength];
        reader.ReadBytes(bytes);
        return bytes;
    }

    private static async Task FinishFailedStartAsync(LowLagMediaRecording? recording)
    {
        if (recording is null)
        {
            return;
        }

        try
        {
            await recording.FinishAsync();
        }
        catch
        {
            // The original, deterministic startup failure remains authoritative.
        }
    }

    private static bool IsAccessDenied(Exception exception) =>
        exception is UnauthorizedAccessException ||
        exception is COMException { HResult: unchecked((int)0x80070005) };

    private sealed class CaptureSession : IDisposable
    {
        public CaptureSession(
            MediaCapture capture,
            InMemoryRandomAccessStream stream,
            LowLagMediaRecording recording)
        {
            Capture = capture;
            Stream = stream;
            Recording = recording;
            Stopwatch = Stopwatch.StartNew();
        }

        public MediaCapture Capture { get; }

        public InMemoryRandomAccessStream Stream { get; }

        public LowLagMediaRecording Recording { get; }

        public Stopwatch Stopwatch { get; }

        public CancellationTokenSource LimitCancellation { get; } = new();

        public Task? LimitMonitor { get; set; }

        public bool StopIssued { get; set; }

        public MicrophoneCaptureException? LimitFailure { get; set; }

        public void Dispose()
        {
            LimitCancellation.Cancel();
            LimitCancellation.Dispose();
            Stopwatch.Stop();
            Stream.Dispose();
            Capture.Dispose();
        }
    }
}

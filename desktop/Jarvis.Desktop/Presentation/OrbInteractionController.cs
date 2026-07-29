using System.ComponentModel;
using System.Runtime.CompilerServices;
using Jarvis.Desktop.Models;
using Jarvis.Desktop.Services;

namespace Jarvis.Desktop.Presentation;

public sealed class OrbInteractionController : INotifyPropertyChanged, IDisposable
{
    private const int AutoSendDelaySeconds = 2;
    private readonly IVoiceInteractionService _voiceService;
    private CancellationTokenSource? _activeOperation;
    private CancellationTokenSource? _countdown;
    private OrbInteractionState _state = OrbInteractionState.Idle;
    private string? _detail;
    private string _transcript = string.Empty;
    private string _response = string.Empty;
    private int? _autoSendCountdown;
    private bool _requiresManualConfirmation;
    private bool _isHolding;
    private bool _isDisposed;

    public OrbInteractionController(IVoiceInteractionService voiceService)
    {
        _voiceService = voiceService;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public OrbInteractionState State
    {
        get => _state;
        private set
        {
            if (_state == value)
            {
                return;
            }

            _state = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Presentation));
            OnPropertyChanged(nameof(CanSubmitTranscript));
        }
    }

    public OrbPresentation Presentation => OrbPresentationCatalog.Get(State, _detail);

    public string Transcript
    {
        get => _transcript;
        private set
        {
            if (_transcript == value)
            {
                return;
            }

            _transcript = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(CanSubmitTranscript));
        }
    }

    public string Response
    {
        get => _response;
        private set
        {
            if (_response == value)
            {
                return;
            }

            _response = value;
            OnPropertyChanged();
        }
    }

    public int? AutoSendCountdown
    {
        get => _autoSendCountdown;
        private set
        {
            if (_autoSendCountdown == value)
            {
                return;
            }

            _autoSendCountdown = value;
            OnPropertyChanged();
        }
    }

    public bool RequiresManualConfirmation
    {
        get => _requiresManualConfirmation;
        private set
        {
            if (_requiresManualConfirmation == value)
            {
                return;
            }

            _requiresManualConfirmation = value;
            OnPropertyChanged();
        }
    }

    public bool CanSubmitTranscript =>
        _voiceService.IsAvailable &&
        !string.IsNullOrWhiteSpace(Transcript) &&
        State is OrbInteractionState.Idle or OrbInteractionState.Error;

    public async Task BeginHoldAsync()
    {
        if (_isHolding || State == OrbInteractionState.Lockdown)
        {
            return;
        }

        CancelAutoSend();
        _isHolding = true;

        if (State == OrbInteractionState.Speaking)
        {
            await _voiceService.StopSpeakingAsync(CancellationToken.None);
            SetState(OrbInteractionState.Idle);
        }

        if (!_voiceService.IsAvailable)
        {
            _isHolding = false;
            SetState(OrbInteractionState.Error, _voiceService.AvailabilityMessage);
            return;
        }

        var operation = ReplaceActiveOperation();

        try
        {
            await _voiceService.StartCaptureAsync(operation.Token);
            SetState(OrbInteractionState.Listening);
        }
        catch (OperationCanceledException)
        {
            SetState(OrbInteractionState.Idle);
        }
        catch (Exception exception)
        {
            _isHolding = false;
            SetState(OrbInteractionState.Error, ToSafeMessage(exception));
        }
    }

    public async Task EndHoldAsync()
    {
        if (!_isHolding)
        {
            return;
        }

        _isHolding = false;

        var operation = _activeOperation;
        if (State != OrbInteractionState.Listening || operation is null)
        {
            return;
        }

        try
        {
            SetState(OrbInteractionState.Transcribing);
            var transcription = await _voiceService.StopAndTranscribeAsync(operation.Token);

            if (string.IsNullOrWhiteSpace(transcription.Text))
            {
                SetState(OrbInteractionState.Error, "Es wurde keine verständliche Sprache erkannt.");
                return;
            }

            Transcript = transcription.Text.Trim();
            RequiresManualConfirmation = transcription.RequiresManualConfirmation;
            SetState(OrbInteractionState.Idle);

            if (!RequiresManualConfirmation)
            {
                await StartAutoSendCountdownAsync();
            }
        }
        catch (OperationCanceledException)
        {
            SetState(OrbInteractionState.Idle);
        }
        catch (Exception exception)
        {
            SetState(OrbInteractionState.Error, ToSafeMessage(exception));
        }
    }

    public async Task CancelHoldAsync()
    {
        _isHolding = false;
        await CancelActiveOperationAsync();

        if (State != OrbInteractionState.Lockdown)
        {
            SetState(OrbInteractionState.Idle);
        }
    }

    public void UpdateTranscript(string text)
    {
        CancelAutoSend();
        RequiresManualConfirmation = false;
        Transcript = text;

        if (State == OrbInteractionState.Error)
        {
            SetState(OrbInteractionState.Idle);
        }
    }

    public async Task SubmitTranscriptAsync()
    {
        CancelAutoSend();

        if (!_voiceService.IsAvailable)
        {
            SetState(OrbInteractionState.Error, _voiceService.AvailabilityMessage);
            return;
        }

        var text = Transcript.Trim();
        if (text.Length == 0 || State == OrbInteractionState.Lockdown)
        {
            return;
        }

        var operation = ReplaceActiveOperation();
        RequiresManualConfirmation = false;

        try
        {
            SetState(OrbInteractionState.Thinking);
            var turn = await _voiceService.SubmitAsync(text, operation.Token);
            Response = turn.Text;

            if (turn.SpeakAutomatically && !string.IsNullOrWhiteSpace(turn.Text))
            {
                SetState(OrbInteractionState.Speaking);
                await _voiceService.SpeakAsync(turn.Text, operation.Token);
            }

            SetState(OrbInteractionState.Idle);
        }
        catch (OperationCanceledException)
        {
            if (State != OrbInteractionState.Lockdown)
            {
                SetState(OrbInteractionState.Idle);
            }
        }
        catch (Exception exception)
        {
            SetState(OrbInteractionState.Error, ToSafeMessage(exception));
        }
    }

    public async Task EnterLockdownAsync()
    {
        CancelAutoSend();
        _isHolding = false;
        await CancelActiveOperationAsync();
        Transcript = string.Empty;
        Response = string.Empty;
        SetState(OrbInteractionState.Lockdown);
    }

    public void ExitLockdownAfterVerifiedApproval()
    {
        if (State == OrbInteractionState.Lockdown)
        {
            SetState(OrbInteractionState.Idle);
        }
    }

    public async Task CancelAsync()
    {
        CancelAutoSend();
        _isHolding = false;
        await CancelActiveOperationAsync();

        if (State != OrbInteractionState.Lockdown)
        {
            SetState(OrbInteractionState.Idle);
        }
    }

    public void Dispose()
    {
        if (_isDisposed)
        {
            return;
        }

        _isDisposed = true;
        _countdown?.Cancel();
        _countdown?.Dispose();
        _countdown = null;
        _activeOperation?.Cancel();
        _activeOperation?.Dispose();
        _activeOperation = null;
    }

    private async Task StartAutoSendCountdownAsync()
    {
        CancelAutoSend();
        var countdown = new CancellationTokenSource();
        _countdown = countdown;

        try
        {
            for (var seconds = AutoSendDelaySeconds; seconds > 0; seconds--)
            {
                AutoSendCountdown = seconds;
                await Task.Delay(TimeSpan.FromSeconds(1), countdown.Token);
            }

            AutoSendCountdown = null;
            await SubmitTranscriptAsync();
        }
        catch (OperationCanceledException)
        {
            AutoSendCountdown = null;
        }
    }

    private void CancelAutoSend()
    {
        _countdown?.Cancel();
        _countdown?.Dispose();
        _countdown = null;
        AutoSendCountdown = null;
    }

    private CancellationTokenSource ReplaceActiveOperation()
    {
        _activeOperation?.Cancel();
        _activeOperation?.Dispose();
        _activeOperation = new CancellationTokenSource();
        return _activeOperation;
    }

    private async Task CancelActiveOperationAsync()
    {
        _activeOperation?.Cancel();

        try
        {
            await _voiceService.CancelAsync(CancellationToken.None);
        }
        finally
        {
            _activeOperation?.Dispose();
            _activeOperation = null;
        }
    }

    private void SetState(OrbInteractionState state, string? detail = null)
    {
        _detail = detail;
        State = state;
        OnPropertyChanged(nameof(Presentation));
    }

    private static string ToSafeMessage(Exception exception) => exception switch
    {
        VoiceInteractionUnavailableException => exception.Message,
        _ => "Die Sprachinteraktion ist fehlgeschlagen. Weitere Details stehen im lokalen Betriebslog.",
    };

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

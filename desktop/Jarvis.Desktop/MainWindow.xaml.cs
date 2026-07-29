using System.ComponentModel;
using Jarvis.Desktop.Models;
using Jarvis.Desktop.Presentation;
using Jarvis.Desktop.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Jarvis.Desktop;

public sealed partial class MainWindow : Window, IDisposable
{
    private readonly UnconfiguredVoiceInteractionService _voiceService = new();
    private readonly OrbInteractionController _controller;
    private bool _isApplyingControllerText;
    private bool _isDisposed;

    public MainWindow()
    {
        InitializeComponent();
        _controller = new OrbInteractionController(_voiceService);
        _controller.PropertyChanged += OnControllerPropertyChanged;
        Closed += OnClosed;

        // Reduced motion defaults to the safest static presentation until the
        // Windows preference adapter is introduced as an isolated service.
        VoiceOrb.SetReducedMotion(true);
        RenderControllerState();
    }

    private async void OnOrbHoldStarted(object sender, EventArgs e) =>
        await _controller.BeginHoldAsync();

    private async void OnOrbHoldEnded(object sender, EventArgs e) =>
        await _controller.EndHoldAsync();

    private async void OnOrbHoldCanceled(object sender, EventArgs e) =>
        await _controller.CancelHoldAsync();

    private void OnTranscriptTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isApplyingControllerText)
        {
            _controller.UpdateTranscript(TranscriptEditor.Text);
        }
    }

    private async void OnSendClicked(object sender, RoutedEventArgs e) =>
        await _controller.SubmitTranscriptAsync();

    private async void OnRootKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Escape)
        {
            return;
        }

        await _controller.CancelAsync();
        e.Handled = true;
    }

    private void OnControllerPropertyChanged(object? sender, PropertyChangedEventArgs e) =>
        RenderControllerState();

    private void OnClosed(object sender, WindowEventArgs args)
    {
        Dispose();
    }

    public void Dispose()
    {
        if (_isDisposed)
        {
            return;
        }

        _isDisposed = true;
        _controller.PropertyChanged -= OnControllerPropertyChanged;
        _controller.Dispose();
    }

    private void RenderControllerState()
    {
        VoiceOrb.ApplyState(_controller.State, _controller.Presentation.Hint);

        if (TranscriptEditor.Text != _controller.Transcript)
        {
            _isApplyingControllerText = true;
            TranscriptEditor.Text = _controller.Transcript;
            _isApplyingControllerText = false;
        }

        SendButton.IsEnabled = _controller.CanSubmitTranscript;
        ConfirmationNotice.Visibility = _controller.RequiresManualConfirmation
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (_controller.AutoSendCountdown is int seconds)
        {
            CountdownText.Text = $"Senden in {seconds}s";
            CountdownBadge.Visibility = Visibility.Visible;
        }
        else
        {
            CountdownBadge.Visibility = Visibility.Collapsed;
        }

        ResponseText.Text = string.IsNullOrWhiteSpace(_controller.Response)
            ? "Hier erscheint später die freigegebene Antwort des Backend-Modelladapters."
            : _controller.Response;

        IntegrationStatusText.Text = _voiceService.AvailabilityMessage;
    }
}

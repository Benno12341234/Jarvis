using Jarvis.Desktop.Models;
using Microsoft.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.System;
using Windows.UI;

namespace Jarvis.Desktop.Controls;

public sealed partial class JarvisOrb : UserControl
{
    private OrbInteractionState _state = OrbInteractionState.Idle;
    private string? _detail;
    private bool _isPointerHeld;
    private bool _isKeyboardHeld;
    private bool _isReducedMotionEnabled;
    private Storyboard? _runningStoryboard;

    public JarvisOrb()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    public event EventHandler? HoldStarted;

    public event EventHandler? HoldEnded;

    public event EventHandler? HoldCanceled;

    public void ApplyState(OrbInteractionState state, string? detail = null)
    {
        _state = state;
        _detail = detail;

        if (IsLoaded)
        {
            UpdateVisuals();
        }
    }

    public void SetReducedMotion(bool enabled)
    {
        _isReducedMotionEnabled = enabled;

        if (IsLoaded)
        {
            UpdateAnimation();
        }
    }

    private void OnLoaded(object sender, RoutedEventArgs e) => UpdateVisuals();

    private void OnUnloaded(object sender, RoutedEventArgs e) => StopAnimation();

    private void UpdateVisuals()
    {
        var presentation = OrbPresentationCatalog.Get(_state, _detail);
        StateLabel.Text = presentation.Label;
        StateHint.Text = presentation.Hint;
        VisualMarkText.Text = presentation.VisualMark;
        AutomationProperties.SetName(InteractionSurface, presentation.AccessibleName);
        AutomationProperties.SetHelpText(InteractionSurface, presentation.Hint);
        ToolTipService.SetToolTip(InteractionSurface, presentation.Hint);

        var colors = GetColors(_state);
        OuterHalo.Fill = new SolidColorBrush(colors.Halo);
        InnerGlow.Fill = new SolidColorBrush(colors.Glow);
        ProcessingRing.Stroke = new SolidColorBrush(colors.Ring);
        VisualMarkText.Foreground = new SolidColorBrush(colors.Mark);

        if (OrbCore.Fill is LinearGradientBrush coreBrush)
        {
            coreBrush.GradientStops[0].Color = colors.CoreStart;
            coreBrush.GradientStops[1].Color = colors.CoreMiddle;
            coreBrush.GradientStops[2].Color = colors.CoreEnd;
        }

        ProcessingRing.Visibility = _state is OrbInteractionState.Transcribing or OrbInteractionState.Thinking
            ? Visibility.Visible
            : Visibility.Collapsed;

        InteractionSurface.IsEnabled = _state != OrbInteractionState.Lockdown;
        UpdateAnimation();
    }

    private void UpdateAnimation()
    {
        StopAnimation();
        HaloScale.ScaleX = 1;
        HaloScale.ScaleY = 1;
        ProcessingRotation.Angle = 0;

        if (_isReducedMotionEnabled)
        {
            OuterHalo.Opacity = _state == OrbInteractionState.Lockdown ? 0.10 : 0.30;
            return;
        }

        var resourceKey = _state switch
        {
            OrbInteractionState.Listening or OrbInteractionState.Speaking => "ActivePulse",
            OrbInteractionState.Transcribing or OrbInteractionState.Thinking => "ProcessingSpin",
            OrbInteractionState.Idle => "IdlePulse",
            _ => null,
        };

        if (resourceKey is null || Resources[resourceKey] is not Storyboard storyboard)
        {
            OuterHalo.Opacity = _state == OrbInteractionState.Lockdown ? 0.10 : 0.24;
            return;
        }

        _runningStoryboard = storyboard;
        _runningStoryboard.Begin();
    }

    private void StopAnimation()
    {
        _runningStoryboard?.Stop();
        _runningStoryboard = null;
    }

    private void OnPointerPressed(object sender, PointerRoutedEventArgs e)
    {
        var point = e.GetCurrentPoint(InteractionSurface);
        if (e.Pointer.PointerDeviceType == PointerDeviceType.Mouse && !point.Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (_isPointerHeld)
        {
            return;
        }

        _isPointerHeld = true;
        InteractionSurface.CapturePointer(e.Pointer);
        HoldStarted?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void OnPointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (!_isPointerHeld)
        {
            return;
        }

        _isPointerHeld = false;
        InteractionSurface.ReleasePointerCapture(e.Pointer);
        HoldEnded?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void OnPointerCanceled(object sender, PointerRoutedEventArgs e) => CancelPointerHold(e);

    private void OnPointerCaptureLost(object sender, PointerRoutedEventArgs e)
    {
        if (_isPointerHeld)
        {
            CancelPointerHold(e);
        }
    }

    private void CancelPointerHold(PointerRoutedEventArgs e)
    {
        if (!_isPointerHeld)
        {
            return;
        }

        _isPointerHeld = false;
        HoldCanceled?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void OnKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape && (_isKeyboardHeld || _isPointerHeld))
        {
            _isKeyboardHeld = false;
            _isPointerHeld = false;
            HoldCanceled?.Invoke(this, EventArgs.Empty);
            e.Handled = true;
            return;
        }

        if (e.Key is not (VirtualKey.Space or VirtualKey.Enter) || _isKeyboardHeld)
        {
            return;
        }

        _isKeyboardHeld = true;
        HoldStarted?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void OnKeyUp(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key is not (VirtualKey.Space or VirtualKey.Enter) || !_isKeyboardHeld)
        {
            return;
        }

        _isKeyboardHeld = false;
        HoldEnded?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void OnLostFocus(object sender, RoutedEventArgs e)
    {
        if (!_isKeyboardHeld)
        {
            return;
        }

        _isKeyboardHeld = false;
        HoldCanceled?.Invoke(this, EventArgs.Empty);
    }

    private static OrbColors GetColors(OrbInteractionState state) => state switch
    {
        OrbInteractionState.Idle => new(
            Color.FromArgb(255, 77, 220, 247),
            Color.FromArgb(255, 91, 229, 250),
            Color.FromArgb(255, 18, 119, 229),
            Color.FromArgb(255, 8, 50, 99),
            Color.FromArgb(255, 223, 251, 255),
            Color.FromArgb(255, 167, 236, 250),
            Color.FromArgb(255, 6, 29, 50)),
        OrbInteractionState.Listening => new(
            Color.FromArgb(255, 80, 233, 255),
            Color.FromArgb(255, 120, 245, 255),
            Color.FromArgb(255, 0, 166, 229),
            Color.FromArgb(255, 3, 57, 92),
            Colors.White,
            Color.FromArgb(255, 191, 249, 255),
            Color.FromArgb(255, 4, 37, 57)),
        OrbInteractionState.Transcribing => new(
            Color.FromArgb(255, 65, 205, 255),
            Color.FromArgb(255, 90, 218, 255),
            Color.FromArgb(255, 44, 143, 244),
            Color.FromArgb(255, 10, 39, 89),
            Colors.White,
            Color.FromArgb(255, 176, 235, 255),
            Color.FromArgb(255, 5, 31, 57)),
        OrbInteractionState.Thinking => new(
            Color.FromArgb(255, 73, 172, 255),
            Color.FromArgb(255, 93, 198, 255),
            Color.FromArgb(255, 67, 104, 232),
            Color.FromArgb(255, 23, 31, 92),
            Colors.White,
            Color.FromArgb(255, 191, 217, 255),
            Color.FromArgb(255, 9, 23, 54)),
        OrbInteractionState.Speaking => new(
            Color.FromArgb(255, 74, 235, 217),
            Color.FromArgb(255, 104, 245, 232),
            Color.FromArgb(255, 11, 151, 180),
            Color.FromArgb(255, 7, 54, 86),
            Colors.White,
            Color.FromArgb(255, 184, 255, 245),
            Color.FromArgb(255, 3, 40, 51)),
        OrbInteractionState.Error => new(
            Color.FromArgb(255, 255, 133, 120),
            Color.FromArgb(255, 255, 178, 153),
            Color.FromArgb(255, 190, 72, 79),
            Color.FromArgb(255, 82, 24, 37),
            Colors.White,
            Color.FromArgb(255, 255, 196, 188),
            Color.FromArgb(255, 72, 15, 24)),
        OrbInteractionState.Lockdown => new(
            Color.FromArgb(255, 119, 132, 148),
            Color.FromArgb(255, 137, 151, 168),
            Color.FromArgb(255, 73, 86, 103),
            Color.FromArgb(255, 29, 36, 46),
            Color.FromArgb(255, 212, 219, 227),
            Color.FromArgb(255, 151, 163, 178),
            Color.FromArgb(255, 20, 25, 32)),
        _ => throw new ArgumentOutOfRangeException(nameof(state), state, null),
    };

    private sealed record OrbColors(
        Color Halo,
        Color CoreStart,
        Color CoreMiddle,
        Color CoreEnd,
        Color Glow,
        Color Ring,
        Color Mark);
}

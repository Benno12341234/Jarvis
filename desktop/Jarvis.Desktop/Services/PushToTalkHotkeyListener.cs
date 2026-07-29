using System;
using Windows.System;

namespace Jarvis.Desktop.Services;

public sealed class PushToTalkHotkeyOptions
{
    public VirtualKey PrimaryKey { get; set; } = VirtualKey.Space;
    public bool RequireControl { get; set; } = true;
    public bool RequireShift { get; set; } = true;
    public bool IsEnabled { get; set; } = true;
}

public sealed class PushToTalkHotkeyListener : IDisposable
{
    private readonly PushToTalkHotkeyOptions _options;
    private bool _isPressed;
    private bool _isLockdownActive;

    public PushToTalkHotkeyListener(PushToTalkHotkeyOptions? options = null)
    {
        _options = options ?? new PushToTalkHotkeyOptions();
    }

    public event EventHandler? HotkeyPressed;
    public event EventHandler? HotkeyReleased;
    public event EventHandler? HotkeyCanceled;

    public bool IsPressed => _isPressed;
    public bool IsEnabled => _options.IsEnabled && !_isLockdownActive;

    public void SetLockdownActive(bool active)
    {
        _isLockdownActive = active;
        if (_isLockdownActive && _isPressed)
        {
            _isPressed = false;
            HotkeyCanceled?.Invoke(this, EventArgs.Empty);
        }
    }

    public void ProcessKeyDown(VirtualKey key, bool controlDown, bool shiftDown)
    {
        if (!IsEnabled || _isPressed)
        {
            return;
        }

        if (key == _options.PrimaryKey &&
            (!_options.RequireControl || controlDown) &&
            (!_options.RequireShift || shiftDown))
        {
            _isPressed = true;
            HotkeyPressed?.Invoke(this, EventArgs.Empty);
        }
        else if (key == VirtualKey.Escape && _isPressed)
        {
            _isPressed = false;
            HotkeyCanceled?.Invoke(this, EventArgs.Empty);
        }
    }

    public void ProcessKeyUp(VirtualKey key)
    {
        if (_isPressed && key == _options.PrimaryKey)
        {
            _isPressed = false;
            HotkeyReleased?.Invoke(this, EventArgs.Empty);
        }
    }

    public void Dispose()
    {
        _isPressed = false;
    }
}

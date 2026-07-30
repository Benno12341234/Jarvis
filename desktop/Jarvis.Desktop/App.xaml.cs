using Microsoft.UI.Xaml;

namespace Jarvis.Desktop;

public partial class App : Application
{
    private Window? _window;

    public App()
    {
        UnhandledException += OnUnhandledException;
        InitializeComponent();
    }

    private void OnUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        try
        {
            var logPath = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(Environment.ProcessPath) ?? ".", "jarvis_app.log");
            System.IO.File.AppendAllText(logPath, $"[{DateTime.Now:O}] UNHANDLED XAML EXCEPTION: {e.Message}\n{e.Exception}\n");
        }
        catch
        {
            // ignore logging failure
        }
        e.Handled = true;
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            var logPath = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(Environment.ProcessPath) ?? ".", "jarvis_app.log");
            System.IO.File.AppendAllText(logPath, $"[{DateTime.Now:O}] OnLaunched executing...\n");

            _window = new MainWindow();
            _window.AppWindow.Show(true);
            _window.Activate();

            System.IO.File.AppendAllText(logPath, $"[{DateTime.Now:O}] Window activated successfully.\n");
        }
        catch (Exception ex)
        {
            var logPath = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(Environment.ProcessPath) ?? ".", "jarvis_app.log");
            System.IO.File.AppendAllText(logPath, $"[{DateTime.Now:O}] ONLAUNCHED EXCEPTION: {ex}\n");
            throw;
        }
    }
}

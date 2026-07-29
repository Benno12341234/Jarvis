using Jarvis.Desktop.Models;

namespace Jarvis.Desktop.Services.Backend;

/// <summary>
/// Owns exactly one backend process and its authenticated loopback client.
/// </summary>
public interface IBackendProcessHost : IAsyncDisposable
{
    bool IsRunning { get; }

    BackendSessionInfo? Session { get; }

    HttpClient Client { get; }

    Task<BackendSessionInfo> StartAsync(CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Immutable, non-secret process launch configuration.
/// </summary>
public sealed class BackendProcessLaunchOptions
{
    private static readonly TimeSpan DefaultStartupTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan DefaultShutdownTimeout = TimeSpan.FromSeconds(5);

    public BackendProcessLaunchOptions(
        string executablePath,
        IEnumerable<string>? arguments = null,
        string? workingDirectory = null,
        TimeSpan? startupTimeout = null,
        TimeSpan? shutdownTimeout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);

        if (!Path.IsPathFullyQualified(executablePath))
        {
            throw new ArgumentException("The backend executable path must be absolute.", nameof(executablePath));
        }

        var normalizedExecutablePath = Path.GetFullPath(executablePath);
        var normalizedWorkingDirectory = string.IsNullOrWhiteSpace(workingDirectory)
            ? Path.GetDirectoryName(normalizedExecutablePath)
            : Path.GetFullPath(workingDirectory);

        if (string.IsNullOrWhiteSpace(normalizedWorkingDirectory))
        {
            throw new ArgumentException("The backend working directory is invalid.", nameof(workingDirectory));
        }

        var copiedArguments = arguments?.ToArray() ?? [];
        if (copiedArguments.Any(static argument => argument is null))
        {
            throw new ArgumentException("Backend arguments cannot contain null values.", nameof(arguments));
        }

        ExecutablePath = normalizedExecutablePath;
        Arguments = Array.AsReadOnly(copiedArguments);
        WorkingDirectory = normalizedWorkingDirectory;
        StartupTimeout = ValidateTimeout(
            startupTimeout ?? DefaultStartupTimeout,
            nameof(startupTimeout),
            TimeSpan.FromSeconds(1),
            TimeSpan.FromMinutes(2));
        ShutdownTimeout = ValidateTimeout(
            shutdownTimeout ?? DefaultShutdownTimeout,
            nameof(shutdownTimeout),
            TimeSpan.FromMilliseconds(250),
            TimeSpan.FromSeconds(30));
    }

    public string ExecutablePath { get; }

    public IReadOnlyList<string> Arguments { get; }

    public string WorkingDirectory { get; }

    public TimeSpan StartupTimeout { get; }

    public TimeSpan ShutdownTimeout { get; }

    internal void ValidateForLaunch()
    {
        if (!File.Exists(ExecutablePath))
        {
            throw new BackendProcessHostException(
                "backend.executable_missing",
                "The configured JARVIS backend executable is unavailable.");
        }

        if (!Directory.Exists(WorkingDirectory))
        {
            throw new BackendProcessHostException(
                "backend.working_directory_missing",
                "The configured JARVIS backend working directory is unavailable.");
        }
    }

    private static TimeSpan ValidateTimeout(
        TimeSpan timeout,
        string parameterName,
        TimeSpan minimum,
        TimeSpan maximum)
    {
        if (timeout < minimum || timeout > maximum)
        {
            throw new ArgumentOutOfRangeException(parameterName, timeout, "The timeout is outside the supported range.");
        }

        return timeout;
    }
}

public sealed class BackendProcessHostException : InvalidOperationException
{
    public BackendProcessHostException(string code, string message)
        : base(message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    public BackendProcessHostException(string code, string message, Exception innerException)
        : base(message, innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    public string Code { get; }
}

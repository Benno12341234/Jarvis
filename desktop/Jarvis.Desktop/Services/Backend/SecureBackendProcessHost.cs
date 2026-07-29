using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Jarvis.Desktop.Models;

namespace Jarvis.Desktop.Services.Backend;

/// <summary>
/// Supervises one HTTPS-only FastAPI child process authenticated by an ephemeral
/// public-key pin and a one-launch session token.
/// </summary>
public sealed class SecureBackendProcessHost : IBackendProcessHost
{
    private const int ProtocolVersion = 1;
    private const int MaximumBootstrapBytes = 4096;
    private const int MaximumReadinessBytes = 1024;
    private const int MaximumHealthBytes = 4096;
    private const string LoopbackHost = "127.0.0.1";
    private const string SessionHeaderName = "X-JARVIS-Session";
    private static readonly Uri HealthPath = new("api/v1/health", UriKind.Relative);
    private static readonly Uri ShutdownPath = new("api/v1/runtime/shutdown", UriKind.Relative);
    private readonly BackendProcessLaunchOptions _options;
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private Process? _process;
    private HttpClient? _client;
    private EphemeralTlsMaterial? _tlsMaterial;
    private Task? _standardErrorDrain;
    private BackendSessionInfo? _session;
    private string? _sessionToken;
    private bool _isDisposed;

    public SecureBackendProcessHost(BackendProcessLaunchOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public bool IsRunning
    {
        get
        {
            var process = _process;
            if (process is null)
            {
                return false;
            }

            try
            {
                return !process.HasExited;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    public BackendSessionInfo? Session => _session;

    public HttpClient Client => _client ?? throw new BackendProcessHostException(
        "backend.not_running",
        "The supervised JARVIS backend is not running.");

    public async Task<BackendSessionInfo> StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (_process is not null)
            {
                throw new BackendProcessHostException(
                    "backend.already_running",
                    "A supervised JARVIS backend process is already assigned to this host.");
            }

            _options.ValidateForLaunch();
            using var startupCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            startupCancellation.CancelAfter(_options.StartupTimeout);

            Process? process = null;
            HttpClient? client = null;
            EphemeralTlsMaterial? tlsMaterial = null;
            Task? standardErrorDrain = null;
            string? sessionToken = null;

            try
            {
                tlsMaterial = await EphemeralTlsMaterial.CreateAsync(startupCancellation.Token).ConfigureAwait(false);
                sessionToken = CreateBase64UrlSecret();
                process = CreateChildProcess();

                if (!process.Start())
                {
                    throw new BackendProcessHostException(
                        "backend.process_start_failed",
                        "The JARVIS backend process could not be started.");
                }

                standardErrorDrain = DrainStandardErrorAsync(process.StandardError);
                await WriteBootstrapAsync(
                        process,
                        sessionToken,
                        tlsMaterial,
                        startupCancellation.Token)
                    .ConfigureAwait(false);

                var readiness = await ReadAndValidateReadinessAsync(
                        process,
                        startupCancellation.Token)
                    .ConfigureAwait(false);

                if (process.HasExited)
                {
                    throw new BackendProcessHostException(
                        "backend.exited_during_startup",
                        "The JARVIS backend exited before its secure session became ready.");
                }

                var baseAddress = new UriBuilder(Uri.UriSchemeHttps, LoopbackHost, readiness.Port).Uri;
                client = CreatePinnedClient(baseAddress, sessionToken, tlsMaterial.SpkiSha256Pin);

                tlsMaterial.DeleteFilesBestEffort();
                tlsMaterial.ForgetPrivateKeyPassword();
                await VerifyHealthAsync(client, startupCancellation.Token).ConfigureAwait(false);

                var session = new BackendSessionInfo(baseAddress, process.Id, DateTimeOffset.UtcNow);
                _process = process;
                _client = client;
                _tlsMaterial = tlsMaterial;
                _standardErrorDrain = standardErrorDrain;
                _session = session;
                _sessionToken = sessionToken;

                process = null;
                client = null;
                tlsMaterial = null;
                standardErrorDrain = null;
                sessionToken = null;
                return session;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException exception)
            {
                throw new BackendProcessHostException(
                    "backend.startup_timeout",
                    "The JARVIS backend did not establish a secure session before the startup deadline.",
                    exception);
            }
            catch (BackendProcessHostException)
            {
                throw;
            }
            catch (Exception exception)
            {
                throw new BackendProcessHostException(
                    "backend.startup_failed",
                    "The JARVIS backend could not establish a verified local session.",
                    exception);
            }
            finally
            {
                if (process is not null || client is not null || tlsMaterial is not null)
                {
                    await CleanupFailedStartAsync(
                            process,
                            client,
                            tlsMaterial,
                            standardErrorDrain,
                            _options.ShutdownTimeout)
                        .ConfigureAwait(false);
                }

                sessionToken = null;
            }
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            await StopOwnedProcessAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _lifecycleGate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            await StopOwnedProcessAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
            _lifecycleGate.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    private Process CreateChildProcess()
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = _options.ExecutablePath,
            WorkingDirectory = _options.WorkingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false, true),
            StandardOutputEncoding = new UTF8Encoding(false, true),
            StandardErrorEncoding = new UTF8Encoding(false, true),
        };

        foreach (var argument in _options.Arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        return new Process { StartInfo = startInfo };
    }

    private static async Task WriteBootstrapAsync(
        Process process,
        string sessionToken,
        EphemeralTlsMaterial tlsMaterial,
        CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("protocol_version", ProtocolVersion);
            writer.WriteString("session_token", sessionToken);
            writer.WriteString("host", LoopbackHost);
            writer.WriteNumber("port", 0);
            writer.WriteString("certificate_path", tlsMaterial.CertificatePath);
            writer.WriteString("private_key_path", tlsMaterial.PrivateKeyPath);
            writer.WriteString("private_key_password", tlsMaterial.PrivateKeyPassword);
            writer.WriteNumber("parent_process_id", Environment.ProcessId);
            writer.WriteEndObject();
            writer.Flush();
        }

        var length = checked((int)buffer.Length);
        var bytes = buffer.GetBuffer();
        if (length > MaximumBootstrapBytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new BackendProcessHostException(
                "backend.bootstrap_too_large",
                "The secure backend bootstrap document exceeded its maximum size.");
        }

        try
        {
            await process.StandardInput.BaseStream
                .WriteAsync(bytes.AsMemory(0, length), cancellationToken)
                .ConfigureAwait(false);
            await process.StandardInput.BaseStream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            process.StandardInput.Close();
        }
    }

    private static async Task<BackendReadiness> ReadAndValidateReadinessAsync(
        Process process,
        CancellationToken cancellationToken)
    {
        var line = await ReadBoundedUtf8LineAsync(
                process.StandardOutput.BaseStream,
                MaximumReadinessBytes,
                cancellationToken)
            .ConfigureAwait(false);

        try
        {
            using var document = JsonDocument.Parse(line, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });

            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw InvalidReadiness();
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!seen.Add(property.Name) || property.Name is not (
                        "protocol_version" or "process_id" or "host" or "port"))
                {
                    throw InvalidReadiness();
                }
            }

            if (seen.Count != 4 ||
                !TryGetExactInt32(document.RootElement, "protocol_version", out var protocolVersion) ||
                protocolVersion != ProtocolVersion ||
                !TryGetExactInt32(document.RootElement, "process_id", out var processId) ||
                processId != process.Id ||
                !TryGetExactString(document.RootElement, "host", out var host) ||
                !string.Equals(host, LoopbackHost, StringComparison.Ordinal) ||
                !TryGetExactInt32(document.RootElement, "port", out var port) ||
                port is < 49152 or > 65535)
            {
                throw InvalidReadiness();
            }

            return new BackendReadiness(port);
        }
        catch (JsonException exception)
        {
            throw new BackendProcessHostException(
                "backend.readiness_invalid",
                "The JARVIS backend returned an invalid readiness record.",
                exception);
        }
    }

    private static async Task<string> ReadBoundedUtf8LineAsync(
        Stream stream,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        var bytes = ArrayPool<byte>.Shared.Rent(maximumBytes);
        var length = 0;

        try
        {
            while (length < maximumBytes)
            {
                var read = await stream.ReadAsync(
                        bytes.AsMemory(length, 1),
                        cancellationToken)
                    .ConfigureAwait(false);

                if (read == 0)
                {
                    throw new BackendProcessHostException(
                        "backend.readiness_missing",
                        "The JARVIS backend closed before returning its readiness record.");
                }

                if (bytes[length] == (byte)'\n')
                {
                    if (length > 0 && bytes[length - 1] == (byte)'\r')
                    {
                        length--;
                    }

                    if (length == 0)
                    {
                        throw InvalidReadiness();
                    }

                    try
                    {
                        return new UTF8Encoding(false, true).GetString(bytes, 0, length);
                    }
                    catch (DecoderFallbackException exception)
                    {
                        throw new BackendProcessHostException(
                            "backend.readiness_invalid",
                            "The JARVIS backend returned an invalid readiness record.",
                            exception);
                    }
                }

                length++;
            }

            throw new BackendProcessHostException(
                "backend.readiness_too_large",
                "The JARVIS backend readiness record exceeded its maximum size.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            ArrayPool<byte>.Shared.Return(bytes);
        }
    }

    private static HttpClient CreatePinnedClient(Uri baseAddress, string sessionToken, byte[] expectedPin)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    HasExpectedSpkiPin(certificate, expectedPin),
            },
        };

        var client = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseAddress,
            Timeout = Timeout.InfiniteTimeSpan,
        };
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        client.DefaultRequestHeaders.TryAddWithoutValidation(SessionHeaderName, sessionToken);
        return client;
    }

    private static bool HasExpectedSpkiPin(X509Certificate? certificate, ReadOnlySpan<byte> expectedPin)
    {
        if (certificate is null || expectedPin.Length != 32)
        {
            return false;
        }

        try
        {
            var rawCertificate = certificate.Export(X509ContentType.Cert);
            using var candidate = X509CertificateLoader.LoadCertificate(rawCertificate);
            using var publicKey = candidate.GetECDsaPublicKey();
            if (publicKey is null)
            {
                return false;
            }

            var now = DateTime.UtcNow;
            if (now < candidate.NotBefore.ToUniversalTime() || now > candidate.NotAfter.ToUniversalTime())
            {
                return false;
            }

            var subjectPublicKeyInfo = publicKey.ExportSubjectPublicKeyInfo();
            try
            {
                Span<byte> actualPin = stackalloc byte[32];
                SHA256.HashData(subjectPublicKeyInfo, actualPin);
                return CryptographicOperations.FixedTimeEquals(actualPin, expectedPin);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(subjectPublicKeyInfo);
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static async Task VerifyHealthAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, HealthPath);
        using var response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new BackendProcessHostException(
                "backend.health_rejected",
                "The verified JARVIS backend did not pass its authenticated health check.");
        }

        var payload = await ReadBoundedContentAsync(
                response.Content,
                MaximumHealthBytes,
                cancellationToken)
            .ConfigureAwait(false);

        try
        {
            using var document = JsonDocument.Parse(payload);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !TryGetExactString(document.RootElement, "status", out var status) ||
                !string.Equals(status, "healthy", StringComparison.Ordinal) ||
                !TryGetExactString(document.RootElement, "service", out var service) ||
                !string.Equals(service, "jarvis-backend", StringComparison.Ordinal))
            {
                throw new BackendProcessHostException(
                    "backend.health_invalid",
                    "The verified JARVIS backend returned an invalid health response.");
            }
        }
        catch (JsonException exception)
        {
            throw new BackendProcessHostException(
                "backend.health_invalid",
                "The verified JARVIS backend returned an invalid health response.",
                exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static async Task<byte[]> ReadBoundedContentAsync(
        HttpContent content,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > maximumBytes)
        {
            throw new BackendProcessHostException(
                "backend.health_too_large",
                "The JARVIS backend health response exceeded its maximum size.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream(Math.Min(maximumBytes, 1024));
        var block = ArrayPool<byte>.Shared.Rent(1024);

        try
        {
            while (true)
            {
                var remaining = maximumBytes + 1 - checked((int)buffer.Length);
                var read = await stream.ReadAsync(
                        block.AsMemory(0, Math.Min(block.Length, remaining)),
                        cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                await buffer.WriteAsync(block.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                if (buffer.Length > maximumBytes)
                {
                    throw new BackendProcessHostException(
                        "backend.health_too_large",
                        "The JARVIS backend health response exceeded its maximum size.");
                }
            }

            return buffer.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
            ArrayPool<byte>.Shared.Return(block);
        }
    }

    private async Task StopOwnedProcessAsync(CancellationToken cancellationToken)
    {
        var process = _process;
        var client = _client;
        var tlsMaterial = _tlsMaterial;
        var standardErrorDrain = _standardErrorDrain;

        _process = null;
        _client = null;
        _tlsMaterial = null;
        _standardErrorDrain = null;
        _session = null;
        _sessionToken = null;

        if (process is null)
        {
            client?.Dispose();
            tlsMaterial?.Dispose();
            return;
        }

        try
        {
            if (!process.HasExited && client is not null)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, ShutdownPath);
                using var shutdownCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                shutdownCancellation.CancelAfter(_options.ShutdownTimeout);

                try
                {
                    using var response = await client.SendAsync(
                            request,
                            HttpCompletionOption.ResponseHeadersRead,
                            shutdownCancellation.Token)
                        .ConfigureAwait(false);
                }
                catch (HttpRequestException)
                {
                    // A failed graceful request falls through to the bounded child-only stop.
                }
                catch (OperationCanceledException)
                {
                    // Caller cancellation or timeout accelerates the child-only stop.
                }
            }

            await EnsureChildExitedAsync(process, _options.ShutdownTimeout).ConfigureAwait(false);
        }
        finally
        {
            client?.DefaultRequestHeaders.Remove(SessionHeaderName);
            client?.Dispose();
            tlsMaterial?.Dispose();
            process.Dispose();
            await ObserveDrainAsync(standardErrorDrain).ConfigureAwait(false);
        }
    }

    private static async Task CleanupFailedStartAsync(
        Process? process,
        HttpClient? client,
        EphemeralTlsMaterial? tlsMaterial,
        Task? standardErrorDrain,
        TimeSpan shutdownTimeout)
    {
        try
        {
            if (process is not null)
            {
                try
                {
                    process.StandardInput.Close();
                }
                catch (InvalidOperationException)
                {
                }

                await EnsureChildExitedAsync(process, shutdownTimeout).ConfigureAwait(false);
            }
        }
        finally
        {
            client?.DefaultRequestHeaders.Remove(SessionHeaderName);
            client?.Dispose();
            tlsMaterial?.Dispose();
            process?.Dispose();
            await ObserveDrainAsync(standardErrorDrain).ConfigureAwait(false);
        }
    }

    private static async Task EnsureChildExitedAsync(Process process, TimeSpan timeout)
    {
        try
        {
            if (process.HasExited)
            {
                return;
            }

            using var waitCancellation = new CancellationTokenSource(timeout);
            try
            {
                await process.WaitForExitAsync(waitCancellation.Token).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
            }

            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                return;
            }

            using var killCancellation = new CancellationTokenSource(timeout);
            try
            {
                await process.WaitForExitAsync(killCancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw new BackendProcessHostException(
                    "backend.child_termination_failed",
                    "The supervised JARVIS backend process could not be terminated safely.");
            }
        }
        catch (InvalidOperationException)
        {
            // The retained handle no longer refers to a running process.
        }
    }

    private static async Task DrainStandardErrorAsync(TextReader reader)
    {
        var buffer = ArrayPool<char>.Shared.Rent(1024);
        try
        {
            while (await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false) > 0)
            {
                Array.Clear(buffer, 0, buffer.Length);
            }
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            Array.Clear(buffer, 0, buffer.Length);
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    private static async Task ObserveDrainAsync(Task? drainTask)
    {
        if (drainTask is null)
        {
            return;
        }

        try
        {
            await drainTask.ConfigureAwait(false);
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static string CreateBase64UrlSecret()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        try
        {
            return Convert.ToBase64String(bytes)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool TryGetExactInt32(JsonElement root, string name, out int value)
    {
        value = default;
        return root.TryGetProperty(name, out var property) &&
            property.ValueKind == JsonValueKind.Number &&
            property.TryGetInt32(out value);
    }

    private static bool TryGetExactString(JsonElement root, string name, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out var property) || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = property.GetString();
        return value is not null;
    }

    private static BackendProcessHostException InvalidReadiness() => new(
        "backend.readiness_invalid",
        "The JARVIS backend returned an invalid readiness record.");

    private sealed record BackendReadiness(int Port);

    private sealed class EphemeralTlsMaterial : IDisposable
    {
        private static readonly TimeSpan CertificateLifetime = TimeSpan.FromHours(36);
        private bool _isDisposed;

        private EphemeralTlsMaterial(
            string directoryPath,
            string certificatePath,
            string privateKeyPath,
            string privateKeyPassword,
            byte[] spkiSha256Pin)
        {
            DirectoryPath = directoryPath;
            CertificatePath = certificatePath;
            PrivateKeyPath = privateKeyPath;
            PrivateKeyPassword = privateKeyPassword;
            SpkiSha256Pin = spkiSha256Pin;
        }

        public string DirectoryPath { get; }

        public string CertificatePath { get; }

        public string PrivateKeyPath { get; }

        public string PrivateKeyPassword { get; private set; }

        public byte[] SpkiSha256Pin { get; }

        public static async Task<EphemeralTlsMaterial> CreateAsync(CancellationToken cancellationToken)
        {
            var directoryPath = Path.Combine(
                Path.GetTempPath(),
                "Jarvis",
                "backend",
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant());
            var certificatePath = Path.Combine(directoryPath, "certificate.pem");
            var privateKeyPath = Path.Combine(directoryPath, "private-key.pem");
            Directory.CreateDirectory(directoryPath);

            byte[]? subjectPublicKeyInfo = null;
            byte[]? encryptedPrivateKey = null;
            char[]? privateKeyPem = null;
            string? privateKeyPassword = null;
            byte[]? spkiPin = null;

            try
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest(
                    "CN=JARVIS Ephemeral Loopback Backend",
                    key,
                    HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new("1.3.6.1.5.5.7.3.1", "TLS Web Server Authentication") },
                    true));
                var subjectAlternativeName = new SubjectAlternativeNameBuilder();
                subjectAlternativeName.AddIpAddress(IPAddress.Loopback);
                request.CertificateExtensions.Add(subjectAlternativeName.Build(critical: true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

                var now = DateTimeOffset.UtcNow;
                using var certificate = request.CreateSelfSigned(
                    now.AddMinutes(-2),
                    now.Add(CertificateLifetime));

                subjectPublicKeyInfo = key.ExportSubjectPublicKeyInfo();
                spkiPin = SHA256.HashData(subjectPublicKeyInfo);
                privateKeyPassword = CreateBase64UrlSecret();
                encryptedPrivateKey = key.ExportEncryptedPkcs8PrivateKey(
                    privateKeyPassword.AsSpan(),
                    new PbeParameters(
                        PbeEncryptionAlgorithm.Aes256Cbc,
                        HashAlgorithmName.SHA256,
                        150_000));
                privateKeyPem = PemEncoding.Write("ENCRYPTED PRIVATE KEY", encryptedPrivateKey);

                await File.WriteAllTextAsync(
                        certificatePath,
                        certificate.ExportCertificatePem(),
                        new UTF8Encoding(false, true),
                        cancellationToken)
                    .ConfigureAwait(false);
                await WritePrivateKeyAsync(privateKeyPath, privateKeyPem, cancellationToken).ConfigureAwait(false);

                var result = new EphemeralTlsMaterial(
                    directoryPath,
                    certificatePath,
                    privateKeyPath,
                    privateKeyPassword,
                    spkiPin);
                privateKeyPassword = null;
                spkiPin = null;
                return result;
            }
            catch
            {
                DeleteKnownFilesBestEffort(certificatePath, privateKeyPath, directoryPath);
                throw;
            }
            finally
            {
                if (subjectPublicKeyInfo is not null)
                {
                    CryptographicOperations.ZeroMemory(subjectPublicKeyInfo);
                }

                if (encryptedPrivateKey is not null)
                {
                    CryptographicOperations.ZeroMemory(encryptedPrivateKey);
                }

                if (privateKeyPem is not null)
                {
                    Array.Clear(privateKeyPem, 0, privateKeyPem.Length);
                }

                if (spkiPin is not null)
                {
                    CryptographicOperations.ZeroMemory(spkiPin);
                }

                privateKeyPassword = null;
            }
        }

        public void ForgetPrivateKeyPassword()
        {
            PrivateKeyPassword = string.Empty;
        }

        public void DeleteFilesBestEffort()
        {
            DeleteKnownFilesBestEffort(CertificatePath, PrivateKeyPath, DirectoryPath);
        }

        public void Dispose()
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            ForgetPrivateKeyPassword();
            CryptographicOperations.ZeroMemory(SpkiSha256Pin);
            DeleteFilesBestEffort();
        }

        private static async Task WritePrivateKeyAsync(
            string path,
            ReadOnlyMemory<char> contents,
            CancellationToken cancellationToken)
        {
            await using var file = new FileStream(
                path,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough);
            await using var writer = new StreamWriter(file, new UTF8Encoding(false, true), 4096, leaveOpen: true);
            await writer.WriteAsync(contents, cancellationToken).ConfigureAwait(false);
            await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
            file.Flush(flushToDisk: true);
        }

        private static void DeleteKnownFilesBestEffort(
            string certificatePath,
            string privateKeyPath,
            string directoryPath)
        {
            TryDeleteFile(certificatePath);
            TryDeleteFile(privateKeyPath);

            try
            {
                Directory.Delete(directoryPath, recursive: false);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}

using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Jarvis.Desktop.Services.Backend;

public class VoiceTranscriptionDto
{
    [JsonPropertyName("transcription_id")]
    public string TranscriptionId { get; set; } = string.Empty;

    [JsonPropertyName("text")]
    public string Text { get; set; } = string.Empty;

    [JsonPropertyName("language")]
    public string Language { get; set; } = string.Empty;

    [JsonPropertyName("duration_ms")]
    public int DurationMs { get; set; }

    [JsonPropertyName("quality_score")]
    public double QualityScore { get; set; }
}

public class VoiceSessionDto
{
    [JsonPropertyName("session_id")]
    public string SessionId { get; set; } = string.Empty;

    [JsonPropertyName("state")]
    public string State { get; set; } = string.Empty;

    [JsonPropertyName("provider_id")]
    public string ProviderId { get; set; } = string.Empty;
}

public class VoiceEventDto
{
    [JsonPropertyName("event_id")]
    public string EventId { get; set; } = string.Empty;

    [JsonPropertyName("event_type")]
    public string EventType { get; set; } = string.Empty;

    [JsonPropertyName("provider_id")]
    public string ProviderId { get; set; } = string.Empty;

    [JsonPropertyName("reason_code")]
    public string? ReasonCode { get; set; }
}

public interface IVoiceClient
{
    Task<VoiceTranscriptionDto?> TranscribeAudioAsync(byte[] wavAudio, CancellationToken cancellationToken = default);
    Task<byte[]?> SynthesizeSpeechAsync(string text, string voiceId = "de_DE-male-local", float speed = 1.0f, CancellationToken cancellationToken = default);
    Task<VoiceSessionDto?> CreateVoiceSessionAsync(string actorId = "windows-current-user", string? questId = null, string providerId = "livekit-remote", CancellationToken cancellationToken = default);
    Task<VoiceEventDto?> InterruptVoiceSessionAsync(string sessionId, CancellationToken cancellationToken = default);
    Task<VoiceEventDto?> CloseVoiceSessionAsync(string sessionId, CancellationToken cancellationToken = default);
}

public sealed class VoiceClient : IVoiceClient
{
    private readonly HttpClient _httpClient;

    public VoiceClient(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<VoiceTranscriptionDto?> TranscribeAudioAsync(byte[] wavAudio, CancellationToken cancellationToken = default)
    {
        if (wavAudio == null || wavAudio.Length == 0)
        {
            return null;
        }

        using var content = new ByteArrayContent(wavAudio);
        content.Headers.ContentType = new MediaTypeHeaderValue("audio/wav");

        var response = await _httpClient.PostAsync("/api/v1/voice/transcriptions", content, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<VoiceTranscriptionDto>(cancellationToken: cancellationToken);
    }

    public async Task<byte[]?> SynthesizeSpeechAsync(string text, string voiceId = "de_DE-male-local", float speed = 1.0f, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var payload = new
        {
            text = text,
            voice_id = voiceId,
            speed = speed
        };

        var response = await _httpClient.PostAsJsonAsync("/api/v1/voice/synthesis", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadAsByteArrayAsync(cancellationToken);
    }

    public async Task<VoiceSessionDto?> CreateVoiceSessionAsync(string actorId = "windows-current-user", string? questId = null, string providerId = "livekit-remote", CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            actor_id = actorId,
            quest_id = questId,
            provider_id = providerId
        };

        var response = await _httpClient.PostAsJsonAsync("/api/v1/voice/sessions", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<VoiceSessionDto>(cancellationToken: cancellationToken);
    }

    public async Task<VoiceEventDto?> InterruptVoiceSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.PostAsync($"/api/v1/voice/sessions/{sessionId}/interrupt", null, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<VoiceEventDto>(cancellationToken: cancellationToken);
    }

    public async Task<VoiceEventDto?> CloseVoiceSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.PostAsync($"/api/v1/voice/sessions/{sessionId}/close", null, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<VoiceEventDto>(cancellationToken: cancellationToken);
    }
}

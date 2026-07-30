using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Jarvis.Desktop.Services.Backend;

public class MemoryCandidateDto
{
    [JsonPropertyName("candidate_id")]
    public string CandidateId { get; set; } = string.Empty;

    [JsonPropertyName("owner_id")]
    public string OwnerId { get; set; } = string.Empty;

    [JsonPropertyName("memory_type")]
    public string MemoryType { get; set; } = string.Empty;

    [JsonPropertyName("content")]
    public string Content { get; set; } = string.Empty;

    [JsonPropertyName("confidence_score")]
    public int ConfidenceScore { get; set; }

    [JsonPropertyName("sensitivity")]
    public string Sensitivity { get; set; } = string.Empty;

    [JsonPropertyName("trust_level")]
    public string TrustLevel { get; set; } = string.Empty;
}

public class DurableMemoryDto
{
    [JsonPropertyName("memory_id")]
    public string MemoryId { get; set; } = string.Empty;

    [JsonPropertyName("owner_id")]
    public string OwnerId { get; set; } = string.Empty;

    [JsonPropertyName("memory_type")]
    public string MemoryType { get; set; } = string.Empty;

    [JsonPropertyName("content")]
    public string Content { get; set; } = string.Empty;

    [JsonPropertyName("confidence_score")]
    public int ConfidenceScore { get; set; }

    [JsonPropertyName("version")]
    public int Version { get; set; }
}

public class DetectMemoryApiResponseDto
{
    [JsonPropertyName("candidates")]
    public List<MemoryCandidateDto> Candidates { get; set; } = new();
}

public class ConfirmMemoryApiResponseDto
{
    [JsonPropertyName("durable_memory")]
    public DurableMemoryDto? DurableMemory { get; set; }
}

public interface IMemoryClient
{
    Task<IReadOnlyList<MemoryCandidateDto>> DetectCandidatesAsync(string text, string ownerId, string? projectId = null, CancellationToken cancellationToken = default);
    Task<DurableMemoryDto?> ConfirmCandidateAsync(string candidateId, string ownerId, string? projectId = null, CancellationToken cancellationToken = default);
    Task<bool> RejectCandidateAsync(string candidateId, string ownerId, string? projectId = null, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DurableMemoryDto>> QueryMemoryAsync(string query, string ownerId, string? projectId = null, int limit = 10, CancellationToken cancellationToken = default);
}

public sealed class MemoryClient : IMemoryClient
{
    private readonly HttpClient _httpClient;

    public MemoryClient(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<IReadOnlyList<MemoryCandidateDto>> DetectCandidatesAsync(string text, string ownerId, string? projectId = null, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            text = text,
            owner_id = ownerId,
            project_id = projectId
        };

        var response = await _httpClient.PostAsJsonAsync("/api/v1/memory/detect", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Array.Empty<MemoryCandidateDto>();
        }

        var result = await response.Content.ReadFromJsonAsync<DetectMemoryApiResponseDto>(cancellationToken: cancellationToken);
        return result?.Candidates ?? (IReadOnlyList<MemoryCandidateDto>)Array.Empty<MemoryCandidateDto>();
    }

    public async Task<DurableMemoryDto?> ConfirmCandidateAsync(string candidateId, string ownerId, string? projectId = null, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            owner_id = ownerId,
            project_id = projectId
        };

        var response = await _httpClient.PostAsJsonAsync($"/api/v1/memory/candidates/{candidateId}/confirm", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        var result = await response.Content.ReadFromJsonAsync<ConfirmMemoryApiResponseDto>(cancellationToken: cancellationToken);
        return result?.DurableMemory;
    }

    public async Task<bool> RejectCandidateAsync(string candidateId, string ownerId, string? projectId = null, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            owner_id = ownerId,
            project_id = projectId
        };

        var response = await _httpClient.PostAsJsonAsync($"/api/v1/memory/candidates/{candidateId}/reject", payload, cancellationToken);
        return response.IsSuccessStatusCode;
    }

    public async Task<IReadOnlyList<DurableMemoryDto>> QueryMemoryAsync(string query, string ownerId, string? projectId = null, int limit = 10, CancellationToken cancellationToken = default)
    {
        var queryParams = new List<string>
        {
            $"query={Uri.EscapeDataString(query)}",
            $"owner_id={Uri.EscapeDataString(ownerId)}"
        };
        if (!string.IsNullOrEmpty(projectId))
        {
            queryParams.Add($"project_id={Uri.EscapeDataString(projectId)}");
        }
        queryParams.Add($"limit={limit}");

        var queryString = string.Join("&", queryParams);
        var uri = $"/api/v1/memory/query?{queryString}";

        var response = await _httpClient.GetAsync(uri, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Array.Empty<DurableMemoryDto>();
        }

        var results = await response.Content.ReadFromJsonAsync<List<DurableMemoryDto>>(cancellationToken: cancellationToken);
        return results ?? (IReadOnlyList<DurableMemoryDto>)Array.Empty<DurableMemoryDto>();
    }
}

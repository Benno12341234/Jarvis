using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Jarvis.Desktop.Services.Backend;

public class SecurityFindingDto
{
    [JsonPropertyName("finding_id")]
    public string FindingId { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = string.Empty;

    [JsonPropertyName("sanitized_summary")]
    public string SanitizedSummary { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = string.Empty;

    [JsonPropertyName("confidence")]
    public int Confidence { get; set; }

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;
}

public class FindingApiResponseDto
{
    [JsonPropertyName("finding")]
    public SecurityFindingDto? Finding { get; set; }

    [JsonPropertyName("details")]
    public Dictionary<string, object>? Details { get; set; }
}

public class IngestSarifApiResponseDto
{
    [JsonPropertyName("ingested_count")]
    public int IngestedCount { get; set; }

    [JsonPropertyName("findings")]
    public List<SecurityFindingDto> Findings { get; set; } = new();
}

public interface ISecurityFindingsClient
{
    Task<IReadOnlyList<SecurityFindingDto>> ListFindingsAsync(string? severity = null, string? findingStatus = null, string? sourceScanner = null, int limit = 100, CancellationToken cancellationToken = default);
    Task<Dictionary<string, object>?> GetSummaryAsync(CancellationToken cancellationToken = default);
    Task<FindingApiResponseDto?> GetFindingAsync(string findingId, CancellationToken cancellationToken = default);
    Task<IngestSarifApiResponseDto?> IngestSarifAsync(object sarifDocument, CancellationToken cancellationToken = default);
    Task<SecurityFindingDto?> TriageFindingAsync(string findingId, string? falsePositiveStatus = null, string? approvalStatus = null, string? findingStatus = null, CancellationToken cancellationToken = default);
}

public sealed class SecurityFindingsClient : ISecurityFindingsClient
{
    private readonly HttpClient _httpClient;

    public SecurityFindingsClient(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<IReadOnlyList<SecurityFindingDto>> ListFindingsAsync(string? severity = null, string? findingStatus = null, string? sourceScanner = null, int limit = 100, CancellationToken cancellationToken = default)
    {
        var queryParams = new List<string>();
        if (!string.IsNullOrEmpty(severity)) queryParams.Add($"severity={Uri.EscapeDataString(severity)}");
        if (!string.IsNullOrEmpty(findingStatus)) queryParams.Add($"finding_status={Uri.EscapeDataString(findingStatus)}");
        if (!string.IsNullOrEmpty(sourceScanner)) queryParams.Add($"source_scanner={Uri.EscapeDataString(sourceScanner)}");
        queryParams.Add($"limit={limit}");

        var queryString = string.Join("&", queryParams);
        var uri = $"/api/v1/security-findings?{queryString}";

        var response = await _httpClient.GetAsync(uri, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Array.Empty<SecurityFindingDto>();
        }

        var results = await response.Content.ReadFromJsonAsync<List<SecurityFindingDto>>(cancellationToken: cancellationToken);
        return results ?? (IReadOnlyList<SecurityFindingDto>)Array.Empty<SecurityFindingDto>();
    }

    public async Task<Dictionary<string, object>?> GetSummaryAsync(CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.GetAsync("/api/v1/security-findings/summary", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<Dictionary<string, object>>(cancellationToken: cancellationToken);
    }

    public async Task<FindingApiResponseDto?> GetFindingAsync(string findingId, CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.GetAsync($"/api/v1/security-findings/{findingId}", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<FindingApiResponseDto>(cancellationToken: cancellationToken);
    }

    public async Task<IngestSarifApiResponseDto?> IngestSarifAsync(object sarifDocument, CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.PostAsJsonAsync("/api/v1/security-findings/sarif", sarifDocument, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<IngestSarifApiResponseDto>(cancellationToken: cancellationToken);
    }

    public async Task<SecurityFindingDto?> TriageFindingAsync(string findingId, string? falsePositiveStatus = null, string? approvalStatus = null, string? findingStatus = null, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            false_positive_status = falsePositiveStatus,
            approval_status = approvalStatus,
            finding_status = findingStatus
        };

        var response = await _httpClient.PostAsJsonAsync($"/api/v1/security-findings/{findingId}/triage", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<SecurityFindingDto>(cancellationToken: cancellationToken);
    }
}

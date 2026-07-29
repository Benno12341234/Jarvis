using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Jarvis.Desktop.Services.Backend;

public class QuestRecordDto
{
    [JsonPropertyName("quest_id")]
    public string QuestId { get; set; } = string.Empty;

    [JsonPropertyName("state")]
    public string State { get; set; } = string.Empty;

    [JsonPropertyName("owner_identity")]
    public string OwnerIdentity { get; set; } = string.Empty;

    [JsonPropertyName("quest_type")]
    public string QuestType { get; set; } = string.Empty;

    [JsonPropertyName("event_sequence")]
    public int EventSequence { get; set; }
}

public class QuestApiResponseDto
{
    [JsonPropertyName("record")]
    public QuestRecordDto? Record { get; set; }
}

public class RecoveryDecisionDto
{
    [JsonPropertyName("classification")]
    public string Classification { get; set; } = string.Empty;

    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("target_state")]
    public string TargetState { get; set; } = string.Empty;

    [JsonPropertyName("visible_status")]
    public string VisibleStatus { get; set; } = string.Empty;

    [JsonPropertyName("requires_new_approval")]
    public bool RequiresNewApproval { get; set; }

    [JsonPropertyName("reason_code")]
    public string ReasonCode { get; set; } = string.Empty;
}

public class QuestRecoveryScanResponseDto
{
    [JsonPropertyName("decisions")]
    public List<RecoveryDecisionDto> Decisions { get; set; } = new();
}

public interface IQuestClient
{
    Task<QuestRecordDto?> CreateQuestAsync(string ownerIdentity, string questType, string objective, CancellationToken cancellationToken = default);
    Task<QuestRecordDto?> GetQuestAsync(string questId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<RecoveryDecisionDto>> ScanRecoveryAsync(CancellationToken cancellationToken = default);
}

public sealed class QuestClient : IQuestClient
{
    private readonly HttpClient _httpClient;

    public QuestClient(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<QuestRecordDto?> CreateQuestAsync(string ownerIdentity, string questType, string objective, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            owner_identity = ownerIdentity,
            quest_type = questType,
            objective = objective
        };

        var response = await _httpClient.PostAsJsonAsync("/api/v1/quests", payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        var result = await response.Content.ReadFromJsonAsync<QuestApiResponseDto>(cancellationToken: cancellationToken);
        return result?.Record;
    }

    public async Task<QuestRecordDto?> GetQuestAsync(string questId, CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.GetAsync($"/api/v1/quests/{questId}", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        var result = await response.Content.ReadFromJsonAsync<QuestApiResponseDto>(cancellationToken: cancellationToken);
        return result?.Record;
    }

    public async Task<IReadOnlyList<RecoveryDecisionDto>> ScanRecoveryAsync(CancellationToken cancellationToken = default)
    {
        var response = await _httpClient.PostAsync("/api/v1/quests/recovery/scan", null, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Array.Empty<RecoveryDecisionDto>();
        }

        var result = await response.Content.ReadFromJsonAsync<QuestRecoveryScanResponseDto>(cancellationToken: cancellationToken);
        return result?.Decisions ?? (IReadOnlyList<RecoveryDecisionDto>)Array.Empty<RecoveryDecisionDto>();
    }
}

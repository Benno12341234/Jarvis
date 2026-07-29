using System;
using System.Collections.ObjectModel;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Jarvis.Desktop.Services.Backend;

namespace Jarvis.Desktop.Controls;

public sealed partial class QuestRecoveryLogView : UserControl
{
    private IQuestClient? _questClient;

    public ObservableCollection<RecoveryDecisionDto> Decisions { get; } = new();

    public QuestRecoveryLogView()
    {
        this.InitializeComponent();
        RecoveryListView.ItemsSource = Decisions;
    }

    public void Initialize(IQuestClient questClient)
    {
        _questClient = questClient;
    }

    private async void ScanRecoveryButton_Click(object sender, RoutedEventArgs e)
    {
        if (_questClient is null)
        {
            EngineStatusText.Text = "Offline (Quest client not bound)";
            EngineStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red);
            return;
        }

        ScanRecoveryButton.IsEnabled = false;
        EngineStatusText.Text = "Scanning for interrupted Quests...";

        try
        {
            var results = await _questClient.ScanRecoveryAsync();
            Decisions.Clear();
            foreach (var item in results)
            {
                Decisions.Add(item);
            }

            EngineStatusText.Text = $"Scan complete. {results.Count} decision(s) classified.";
            EngineStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.LimeGreen);
        }
        catch (Exception ex)
        {
            EngineStatusText.Text = $"Scan failed: {ex.Message}";
            EngineStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.OrangeRed);
        }
        finally
        {
            ScanRecoveryButton.IsEnabled = true;
        }
    }
}

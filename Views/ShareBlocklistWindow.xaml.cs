using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using AutoCommand.Contain.Core;

namespace AutoCommand.Views
{
    /// <summary>
    /// Portable blocklist sharing:
    ///   · Export tab: builds a privacy-scrubbed autocommand-blocklist-v1 JSON
    ///     bundle (domains, services, bare .exe names, optional public IPs)
    ///     with live preview, file save, and copy-to-clipboard.
    ///   · Import tab: parses a shared file or clipboard snippet, evaluates
    ///     every item offline (ready / already blocked / warning / refused),
    ///     lets the user pick exactly what to apply, and adopts newly created
    ///     rules into the firewall baseline.
    /// </summary>
    public partial class ShareBlocklistWindow : Window
    {
        private bool _ready;
        private List<DomainBlockSyncService.DomainBlock> _domains = new();
        private List<BlockRecord> _ledger = new();
        private List<BlockedTarget> _inventory = new();
        private HashSet<string> _domainOwnedIps = new(StringComparer.OrdinalIgnoreCase);

        private SharedBlocklist _currentExport = new();
        private SharedBlocklist _loadedImport;
        private List<ImportRowVm> _importRows = new();

        public bool DidImport { get; private set; }

        public ShareBlocklistWindow()
        {
            InitializeComponent();
            Loaded += async (_, _) => await InitializeDataAsync();
        }

        private sealed class ImportRowVm : INotifyPropertyChanged
        {
            private bool _isSelected;
            public event PropertyChangedEventHandler PropertyChanged;

            public ImportItemPlan Plan { get; init; }
            public string KindLabel => Plan.Kind switch
            {
                "domain" => "Domain",
                "service" => "Service",
                "app" => "App",
                "ip" => "IP",
                _ => Plan.Kind,
            };
            public string Key => Plan.Key;
            public bool CanSelect => Plan.CanSelect;
            public bool IsSelected
            {
                get => _isSelected;
                set
                {
                    if (_isSelected == value) return;
                    _isSelected = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
                }
            }
            public string StatusLabel => Plan.Status switch
            {
                ImportItemStatus.Ready => "Ready",
                ImportItemStatus.AlreadyBlocked => "Already on",
                ImportItemStatus.Warning => "⚠ Warning",
                ImportItemStatus.Refused => "⛔ Refused",
                _ => "",
            };
            public Brush StatusBrush { get; init; }
            public string DetailText => string.IsNullOrWhiteSpace(Plan.Note)
                ? Plan.StatusReason
                : $"{Plan.StatusReason} — {Plan.Note}";
        }

        private async Task InitializeDataAsync()
        {
            ExportStatusText.Text = "Reading your current blocks…";
            SaveFileBtn.IsEnabled = false;
            CopyJsonBtn.IsEnabled = false;
            try
            {
                BlocksStore.Load();
                DomainBlockSyncService.Instance.Start();
                _domains = DomainBlockSyncService.Instance.All();
                _domainOwnedIps = DomainBlockSyncService.Instance.AllOwnedIps();
                _ledger = BlocksStore.Records.ToList();
                _inventory = await FirewallService.Instance.GetBlockedInventoryAsync();
                _ready = true;
                RefreshExportPreview();
            }
            catch (Exception ex)
            {
                ExportStatusText.Text = $"Could not load current blocks: {ex.Message}";
            }
        }

        // ── EXPORT TAB ───────────────────────────────────────────────────

        private void ExportOption_Changed(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            RefreshExportPreview();
        }

        private void RefreshExportPreview()
        {
            bool includePaused = IncludePausedChk.IsChecked == true;

            // Compute per-category counts with everything enabled so each
            // checkbox honestly reports how many portable items it adds.
            var full = BlocklistShareService.BuildExport(
                _domains, _ledger, _inventory, _domainOwnedIps,
                new ExportBlocklistOptions
                {
                    IncludeDomains = true,
                    IncludeServices = true,
                    IncludeApps = true,
                    IncludeIps = true,
                    IncludePaused = includePaused,
                });

            IncludeDomainsChk.Content = $"Domains ({full.Domains.Count}) — portable, stays current across CDN rotation";
            IncludeServicesChk.Content = $"Windows services ({full.Services.Count}) — portable service-scoped blocks";
            IncludeAppsChk.Content = $"App filenames ({full.Apps.Count}) — bare .exe names only (paths & usernames stripped)";
            IncludeIpsChk.Content = $"Raw public IPs ({full.Ips.Count}) — off by default (CDN IPs rotate; private/LAN IPs always excluded)";

            _currentExport = BlocklistShareService.BuildExport(
                _domains, _ledger, _inventory, _domainOwnedIps,
                new ExportBlocklistOptions
                {
                    Title = ExportTitleBox.Text,
                    Note = ExportNoteBox.Text,
                    IncludeDomains = IncludeDomainsChk.IsChecked == true,
                    IncludeServices = IncludeServicesChk.IsChecked == true,
                    IncludeApps = IncludeAppsChk.IsChecked == true,
                    IncludeIps = IncludeIpsChk.IsChecked == true,
                    IncludePaused = includePaused,
                });

            ExportPreviewBox.Text = BlocklistShareService.Serialize(_currentExport);
            int total = _currentExport.TotalCount;
            SaveFileBtn.IsEnabled = total > 0;
            CopyJsonBtn.IsEnabled = total > 0;
            ExportStatusText.Text = total == 0
                ? "Nothing selected to export yet. Check at least one non-empty category above."
                : $"Ready to share {total} portable item(s): {_currentExport.Domains.Count} domain(s), " +
                  $"{_currentExport.Services.Count} service(s), {_currentExport.Apps.Count} app(s), {_currentExport.Ips.Count} public IP(s).";
        }

        private void SaveFileBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_currentExport == null || _currentExport.TotalCount == 0) return;
            var dlg = new SaveFileDialog
            {
                Title = "Save shareable AutoCommand blocklist",
                Filter = "AutoCommand Blocklist (*.acblocks.json)|*.acblocks.json|JSON file (*.json)|*.json",
                FileName = $"autocommand-blocklist-{DateTime.Now:yyyy-MM-dd}.acblocks.json",
                DefaultExt = ".acblocks.json",
            };
            if (dlg.ShowDialog(this) != true) return;

            try
            {
                File.WriteAllText(dlg.FileName, BlocklistShareService.Serialize(_currentExport),
                    new System.Text.UTF8Encoding(false));
                ExportStatusText.Text = $"Saved {_currentExport.TotalCount} item(s) to {dlg.FileName}";
            }
            catch (Exception ex)
            {
                ExportStatusText.Text = $"Save failed: {ex.Message}";
            }
        }

        private void CopyJsonBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_currentExport == null || _currentExport.TotalCount == 0) return;
            try
            {
                Clipboard.SetText(BlocklistShareService.Serialize(_currentExport));
                ExportStatusText.Text = $"Copied {_currentExport.TotalCount} portable item(s) to clipboard as JSON.";
            }
            catch (Exception ex)
            {
                ExportStatusText.Text = $"Clipboard copy failed: {ex.Message}";
            }
        }

        // ── IMPORT TAB ───────────────────────────────────────────────────

        private void OpenFileBtn_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Open shared AutoCommand blocklist",
                Filter = "AutoCommand Blocklists (*.acblocks.json;*.json;*.jsonl)|*.acblocks.json;*.json;*.jsonl|All files (*.*)|*.*",
            };
            if (dlg.ShowDialog(this) != true) return;
            try
            {
                LoadImportText(File.ReadAllText(dlg.FileName), Path.GetFileName(dlg.FileName));
            }
            catch (Exception ex)
            {
                ImportStatusText.Text = $"Could not read file: {ex.Message}";
            }
        }

        private void PasteClipboardBtn_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (!Clipboard.ContainsText())
                {
                    ImportStatusText.Text = "Clipboard has no text to import.";
                    return;
                }
                LoadImportText(Clipboard.GetText(), "clipboard");
            }
            catch (Exception ex)
            {
                ImportStatusText.Text = $"Could not read clipboard: {ex.Message}";
            }
        }

        private void LoadImportText(string text, string sourceLabel)
        {
            try
            {
                _loadedImport = BlocklistShareService.Parse(text);
            }
            catch (Exception ex)
            {
                _loadedImport = null;
                _importRows = new List<ImportRowVm>();
                ImportListView.ItemsSource = null;
                ImportHeaderText.Text = $"Could not parse {sourceLabel}.";
                ImportSummaryText.Text = ex.Message;
                ImportStatusText.Text = "";
                UpdateImportButtons();
                return;
            }

            var plans = BlocklistShareService.PlanImport(_loadedImport, _domains, _ledger, _inventory);
            var okBrush = (Brush)TryFindResource("AccentGreenBrush") ?? Brushes.LimeGreen;
            var warnBrush = (Brush)TryFindResource("AccentAmberBrush") ?? Brushes.Goldenrod;
            var errBrush = (Brush)TryFindResource("AccentRedBrush") ?? Brushes.IndianRed;
            var mutedBrush = (Brush)TryFindResource("MutedTextBrush") ?? Brushes.Gray;

            _importRows = plans.Select(p => new ImportRowVm
            {
                Plan = p,
                IsSelected = p.DefaultSelected,
                StatusBrush = p.Status switch
                {
                    ImportItemStatus.Ready => okBrush,
                    ImportItemStatus.Warning => warnBrush,
                    ImportItemStatus.Refused => errBrush,
                    _ => mutedBrush,
                },
            }).ToList();

            ImportListView.ItemsSource = _importRows;

            string title = string.IsNullOrWhiteSpace(_loadedImport.Title)
                ? $"Loaded from {sourceLabel}"
                : $"{_loadedImport.Title} ({sourceLabel})";
            if (!string.IsNullOrWhiteSpace(_loadedImport.Note))
                title += " — " + _loadedImport.Note;
            ImportHeaderText.Text = title;

            int ready = plans.Count(p => p.Status == ImportItemStatus.Ready);
            int warn = plans.Count(p => p.Status == ImportItemStatus.Warning);
            int already = plans.Count(p => p.Status == ImportItemStatus.AlreadyBlocked);
            int refused = plans.Count(p => p.Status == ImportItemStatus.Refused);
            ImportSummaryText.Text =
                $"{plans.Count} item(s): {ready} ready (checked) · {warn} high-impact warning(s) (unchecked) · " +
                $"{already} already blocked · {refused} refused by safety guards.";
            ImportStatusText.Text = "Review the list below, then click Apply to add only the checked items.";
            UpdateImportButtons();
        }

        private void ImportRowCheck_Click(object sender, RoutedEventArgs e) => UpdateImportButtons();

        private void SelectSafeBtn_Click(object sender, RoutedEventArgs e)
        {
            foreach (var r in _importRows)
                r.IsSelected = r.Plan.Status == ImportItemStatus.Ready;
            UpdateImportButtons();
        }

        private void SelectNoneBtn_Click(object sender, RoutedEventArgs e)
        {
            foreach (var r in _importRows)
                r.IsSelected = false;
            UpdateImportButtons();
        }

        private void UpdateImportButtons()
        {
            int selected = _importRows.Count(r => r.IsSelected && r.CanSelect);
            SelectSafeBtn.IsEnabled = _importRows.Count > 0;
            SelectNoneBtn.IsEnabled = _importRows.Count > 0;
            ApplyImportBtn.IsEnabled = selected > 0;
            ApplyImportBtn.Content = selected == 0
                ? "Apply selected blocks"
                : $"Apply {selected} selected block{(selected == 1 ? "" : "s")}";
        }

        private async void ApplyImportBtn_Click(object sender, RoutedEventArgs e)
        {
            var chosen = _importRows.Where(r => r.IsSelected && r.CanSelect).Select(r => r.Plan).ToList();
            if (chosen.Count == 0) return;

            int warnCount = chosen.Count(p => p.Status == ImportItemStatus.Warning);
            if (warnCount > 0)
            {
                var confirm = MessageBox.Show(
                    $"Your selection includes {warnCount} high-impact item(s) marked with ⚠ Warning " +
                    "(core Windows services, critical binaries, or Microsoft/CDN infrastructure).\n\n" +
                    "Blocking them can disrupt updates, login, or connectivity. Apply anyway?\n" +
                    "(You can always undo everything in one click with 🚑 Restore Internet.)",
                    "Confirm high-impact blocks",
                    MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                if (confirm != MessageBoxResult.Yes) return;
            }

            ApplyImportBtn.IsEnabled = false;
            OpenFileBtn.IsEnabled = false;
            PasteClipboardBtn.IsEnabled = false;
            ImportStatusText.Text = $"Applying {chosen.Count} selected block(s)…";
            try
            {
                var res = await BlocklistShareService.ApplyImportAsync(chosen, _loadedImport?.Title);
                await Helpers.FirewallBaselineManager.AdoptLiveBlockRulesAsync();
                DidImport = true;

                // Reload local snapshot so the preview reflects newly added items as "Already on".
                _domains = DomainBlockSyncService.Instance.All();
                _domainOwnedIps = DomainBlockSyncService.Instance.AllOwnedIps();
                _ledger = BlocksStore.Records.ToList();
                _inventory = await FirewallService.Instance.GetBlockedInventoryAsync();
                RefreshExportPreview();

                if (_loadedImport != null)
                    LoadImportText(BlocklistShareService.Serialize(_loadedImport), "imported");

                ImportStatusText.Text =
                    $"Done: {res.DomainsAdded} domain(s), {res.ServicesAdded} service(s), " +
                    $"{res.AppsBlockedLive} live app(s), {res.AppsArmedDormant} dormant watch(es), " +
                    $"{res.IpsAdded} IP(s) added" +
                    (res.Skipped > 0 ? $" · {res.Skipped} skipped" : "") +
                    (res.Failed > 0 ? $" · {res.Failed} failed" : "") + ".";
            }
            catch (Exception ex)
            {
                ImportStatusText.Text = $"Import failed: {ex.Message}";
            }
            finally
            {
                OpenFileBtn.IsEnabled = true;
                PasteClipboardBtn.IsEnabled = true;
                UpdateImportButtons();
            }
        }

        private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();
    }
}

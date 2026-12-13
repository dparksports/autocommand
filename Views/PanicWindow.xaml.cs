using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

using AutoCommand.Contain.Core;
using AutoCommand.Helpers;
using AutoCommand.Services;

namespace AutoCommand.Views
{
    /// <summary>
    /// The panic view: one screen, one giant leased button, one honest
    /// ladder. Opening it is a single click from the status bar; the
    /// restore it performs is a LEASE — every AutoCommand block rule pauses
    /// for ten minutes and re-arms itself (Helpers/PanicLease.cs, which
    /// also re-arms a lease that lapsed while the app was closed), so the
    /// fix is reversible by itself. The ladder answers "is it even us?"
    /// with live checks: our rules, raw egress, name resolution.
    /// </summary>
    public partial class PanicWindow : Window
    {
        private readonly DispatcherTimer _countdown;
        private bool _leaseWasActive;   // panel state mirror, avoids churn
        private bool _disabledByUs;     // this window paused the rules itself

        public PanicWindow()
        {
            InitializeComponent();
            BlocksStore.Load();   // idempotent — rules count must be honest
            _countdown = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _countdown.Tick += (s, e) => CountdownTick();
        }

        private void Window_Loaded(object sender, RoutedEventArgs e)
        {
            if (PanicLease.Active)
            {
                ShowLeasePanel();
                var left = PanicLease.Remaining;
                CountdownText.Text = $"{(int)left.TotalMinutes:00}:{left.Seconds:00}";
            }
            else
            {
                RefreshHeadline();
            }
            DrawRulesRung();
            RunProbes();
            _countdown.Start();
        }

        protected override void OnClosed(EventArgs e)
        {
            _countdown.Stop();
            base.OnClosed(e);
        }

        // ── the restore: a lease, not an amputation ──────────────────────

        private async void RestoreLeaseBtn_Click(object sender, RoutedEventArgs e)
        {
            RestoreLeaseBtn.IsEnabled = false;
            StatusText.Text = "Pausing every AutoCommand block rule…";
            try
            {
                var progress = new Progress<(int Changed, int Matched)>(p =>
                    StatusText.Text = $"Pausing AutoCommand blocks — {p.Changed} rule(s) updated ({p.Matched} matched)…");

                var res = await FirewallService.Instance.SetAllBlocksEnabledSnapshotAsync(false, false, true, progress);

                // Fleet ops bypass SetStatuses by design — log the incident
                // so the Blocks tab's audit digest can answer "when did all
                // my blocks go off, and how far did it reach".
                BlocksStore.LogFleet("fleet-disabled",
                    $"{res.Changed}/{res.Matched} rule(s) disabled", "panic-view");
                await FirewallBaselineManager.ApplyToggleSnapshotAsync(res);

                var blocksRefresh = Owner is MainWindow mw
                    ? mw.RefreshBlocksAfterFleetOpAsync(res.Inventory)
                    : Task.CompletedTask;

                var dnsNote = await NetworkRepair.FlushDnsNoteAsync();
                await blocksRefresh;

                PanicLease.Begin(TimeSpan.FromMinutes(10));
                _disabledByUs = true;
                ShowLeasePanel();
                DrawRulesRung();
                StatusText.Text = dnsNote;
                await RunProbesAsync();
            }
            catch (Exception ex)
            {
                StatusText.Text = $"Restore failed: {ex.Message} — try Process Monitor → Blocked → Manage all.";
            }
            finally
            {
                RestoreLeaseBtn.IsEnabled = true;
            }
        }

        private async void ReArmNowBtn_Click(object sender, RoutedEventArgs e)
        {
            await ReArmAsync("re-armed early from the panic view", "panic-view");
        }

        private void KeepOpenBtn_Click(object sender, RoutedEventArgs e)
        {
            PanicLease.Clear();
            BlocksStore.LogFleet("fleet-keep-open",
                "panic lease cancelled — rules stay disabled until re-enabled", "panic-view");
            Close();
        }

        /// <summary>The re-arm: every AutoCommand rule back ON. Idempotent —
        /// MainWindow runs the same pipeline when a lease expires (including
        /// one that lapsed while the app was closed); double runs are safe.</summary>
        private async Task ReArmAsync(string note, string actor)
        {
            ReArmNowBtn.IsEnabled = false;
            StatusText.Text = "Re-arming every AutoCommand block rule…";
            try
            {
                var res = await FirewallService.Instance.SetAllBlocksEnabledSnapshotAsync(true, false, true, null);
                BlocksStore.LogFleet("fleet-enabled", $"{res.Changed}/{res.Matched} rule(s) {note}", actor);
                await FirewallBaselineManager.ApplyToggleSnapshotAsync(res);
                if (Owner is MainWindow mw) await mw.RefreshBlocksAfterFleetOpAsync(res.Inventory);
                PanicLease.Clear();
                _disabledByUs = false;
                StatusText.Text = $"Blocks are back on ({res.Changed} rule(s) re-armed).";
                RefreshHeadline();
                ShowRestorePanel();
                DrawRulesRung();
            }
            catch (Exception ex)
            {
                StatusText.Text = $"Re-arm failed: {ex.Message} — rules can be re-enabled from Blocked → Manage all.";
            }
            finally
            {
                ReArmNowBtn.IsEnabled = true;
            }
        }

        // ── panels & headline ────────────────────────────────────────────

        private void ShowLeasePanel()
        {
            RestorePanel.Visibility = Visibility.Collapsed;
            LeasePanel.Visibility = Visibility.Visible;
            _leaseWasActive = true;
            HeadlineText.Text = "Your internet is open. Blocks come back on their own.";
            SubText.Text = "Ten minutes from when you pressed the button — no judgment required, no cleanup left behind.";
        }

        private void ShowRestorePanel()
        {
            LeasePanel.Visibility = Visibility.Collapsed;
            RestorePanel.Visibility = Visibility.Visible;
            _leaseWasActive = false;
        }

        private void RefreshHeadline()
        {
            if (!PanicLease.Active && !_leaseWasActive)
            {
                var rules = BlocksStore.Records?.Count ?? 0;
                HeadlineText.Text = rules > 0
                    ? $"Something's wrong? AutoCommand is holding {rules} block rule{(rules == 1 ? "" : "s")}."
                    : "Something's wrong? AutoCommand holds no block rules right now.";
            }
        }

        // ── the countdown ────────────────────────────────────────────────

        private void CountdownTick()
        {
            if (PanicLease.Active)
            {
                var left = PanicLease.Remaining;
                CountdownText.Text = $"{(int)left.TotalMinutes:00}:{left.Seconds:00}";
            }
            else if (_leaseWasActive)
            {
                // the lease expired (MainWindow re-arms the rules — this
                // window only keeps its own face honest)
                ShowRestorePanel();
                DrawRulesRung();
                StatusText.Text = "The ten minutes are up — every block rule is back on.";
            }
        }

        // ── the ladder: is it even us? ───────────────────────────────────

        /// <summary>Rung 0 is measured, never assumed: the rules count and
        /// what we know about the pause state — the lease being active, or
        /// this window having paused the rules itself.</summary>
        private void DrawRulesRung()
        {
            var rules = BlocksStore.Records?.Count ?? 0;
            var paused = PanicLease.Active || _disabledByUs;
            SetRungAt(0,
                paused ? "✓" : "•",
                paused ? $"AutoCommand's {rules} block rule{(rules == 1 ? "" : "s")} — paused"
                       : $"AutoCommand's {rules} block rule{(rules == 1 ? "" : "s")} — ON (blocking)",
                paused ? "AccentGreenBrush" : "TextSecondaryBrush");
        }

        private async Task RunProbesAsync()
        {
            SetRung("…", "Raw internet — checking whether packets leave at all…", "TextSecondaryBrush");
            SetNamedRung("…", "Name lookups (DNS) — checking…", "TextSecondaryBrush");
            LadderVerdict.Text = "";

            var rawTask = NetworkRepair.RawEgressAsync();
            var dnsTask = NetworkRepair.NameResolutionAsync();
            await Task.WhenAll(rawTask, dnsTask);
            var raw = rawTask.Result;
            var dns = dnsTask.Result;

            SetRung(raw ? "✓" : "✗",
                raw ? "Raw internet — packets are leaving this machine"
                    : "Raw internet — nothing is leaving (4s test, 1.1.1.1:53)",
                raw ? "AccentGreenBrush" : "AccentRedBrush");
            SetNamedRung(dns ? "✓" : "✗",
                dns ? "Name lookups — working"
                    : "Name lookups — failing (DNS is the trouble)",
                dns ? "AccentGreenBrush" : "AccentRedBrush");

            LadderVerdict.Text =
                raw && dns ? "All green — if a site still fails, it's that site, not your machine."
                : raw && !dns ? "Packets leave but names don't resolve. The DNS flush above usually fixes this; else it's your VPN or DNS provider."
                : "It's not us — nothing is leaving the machine. Check your VPN, Wi-Fi/router, or ISP. AutoCommand only ever touches its own rules.";
        }

        private async void RunProbes() => await RunProbesAsync();

        // ── ladder plumbing ──────────────────────────────────────────────

        /// <summary>Rebuild the two probe rungs in place (indices 1 and 2,
        /// after the always-present rules rung at index 0) instead of appending.</summary>
        private void SetRung(string glyph, string text, string brushKey)
            => SetRungAt(1, glyph, text, brushKey);

        private void SetNamedRung(string glyph, string text, string brushKey)
            => SetRungAt(2, glyph, text, brushKey);

        private void SetRungAt(int index, string glyph, string text, string brushKey)
        {
            var rung = MakeRung(glyph, text, brushKey);
            while (LadderPanel.Children.Count <= index) LadderPanel.Children.Add(MakeRung("…", "", "TextSecondaryBrush"));
            LadderPanel.Children[index] = rung;
        }

        private static StackPanel MakeRung(string glyph, string text, string brushKey)
        {
            var panel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 3, 0, 3) };
            var icon = new TextBlock
            {
                Text = glyph,
                Width = 22,
                FontSize = 13
            };
            icon.SetResourceReference(TextBlock.ForegroundProperty, brushKey);
            panel.Children.Add(icon);

            var label = new TextBlock
            {
                Text = text,
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap
            };
            label.SetResourceReference(TextBlock.ForegroundProperty, "TextPrimaryBrush");
            panel.Children.Add(label);
            return panel;
        }
    }
}

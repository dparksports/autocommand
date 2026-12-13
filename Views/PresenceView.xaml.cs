using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;

using AutoCommand.Agent.Core.Analyst;
using AutoCommand.Agent.Core.DirectChat;
using AutoCommand.Contain.Core;
using AutoCommand.Engines.Watch;

namespace AutoCommand.Views
{
    /// <summary>
    /// The presence: the analyst standing in front. One breathing mark, one
    /// honest sentence, one horizon line — no feeds, no grids, no dashboard.
    ///
    /// The honesty contract, extended to motion (this file's whole deal):
    ///   • breath rate follows REAL traffic (bounded 6s → 2.4s per cycle),
    ///   • horizon ticks are REAL events (connections seen, denials),
    ///   • the red sweep runs ONLY on a live containment — max once a minute,
    ///     so it stays rare enough to mean something,
    ///   • the posture sentence is only a claim the data supports: with no
    ///     monitor live it says "standing by", never "all quiet".
    ///
    /// Gestures: hover = the quiet specifics (the card), click = look closer
    /// (SeeMoreRequested → MainWindow lands on the live feed).
    /// </summary>
    public partial class PresenceView : UserControl
    {
        /// <summary>Raised on click — "look closer". MainWindow lands the
        /// user on the nearest detail surface (the live feed).</summary>
        public event Action SeeMoreRequested;

        private Storyboard _breath;
        private Storyboard _actPulse;
        private readonly DispatcherTimer _breathTimer;
        private readonly DispatcherTimer _digestTimer;
        private readonly DispatcherTimer _hoverOpenTimer;
        private readonly DispatcherTimer _hoverCloseTimer;
        private DateTime _lastSweep = DateTime.MinValue;
        private bool _inAct;

        // the current measured snapshot — everything the posture and the
        // hover card say is composed from these, never from guesses
        private bool _live;                     // rows seen talking in the last 2 min
        private int _connHour;                  // rows seen in the last hour
        private int _deniedAttemptsHour;        // sum of BlockedAttempts, rows denied in the hour
        private bool _deniedRecent;             // any denial in the last 2 min
        private int _rules;                     // BlocksStore records
        private int _held;                      // held asks (main app: 0 today — Light owns the gate)

        private readonly int[] _allowedByMinute = new int[60];
        private readonly int[] _deniedByMinute = new int[60];

        // the Tier-2 analyst: fire-and-forget, never on the posture's
        // critical path — the presence falls back to its local sentence on
        // every failure path, visibly and immediately
        private bool _analystInFlight;
        private DateTime _lastAnalystAttempt = DateTime.MinValue;
        private static readonly TimeSpan AnalystInterval = TimeSpan.FromHours(6);
        private static readonly TimeSpan AnalystFailureBackoff = TimeSpan.FromMinutes(30);

        public PresenceView()
        {
            InitializeComponent();

            _breathTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _breathTimer.Tick += (s, e) => BreathTick();
            _digestTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
            _digestTimer.Tick += (s, e) => DigestTick();

            _hoverOpenTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(220) };
            _hoverOpenTimer.Tick += (s, e) =>
            {
                _hoverOpenTimer.Stop();
                if (IsLoaded && (RootGrid.IsMouseOver || HoverCardPopup.IsMouseOver))
                    HoverCardPopup.IsOpen = true;
            };
            _hoverCloseTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(220) };
            _hoverCloseTimer.Tick += (s, e) =>
            {
                _hoverCloseTimer.Stop();
                if (!RootGrid.IsMouseOver && !HoverCardPopup.IsMouseOver)
                    HoverCardPopup.IsOpen = false;
            };

            HorizonCanvas.SizeChanged += (s, e) => DrawHorizon();
        }

        private void PresenceView_Loaded(object sender, RoutedEventArgs e)
        {
            // idempotent (BlocksStore.Load migrates legacy files once, in
            // place) — the monitor calls it too; order must not matter
            BlocksStore.Load();
            if (_breath == null) BuildBreath();
            _breath.Begin(this, true);
            _breathTimer.Start();
            _digestTimer.Start();
            DigestTick();
        }

        private void PresenceView_Unloaded(object sender, RoutedEventArgs e)
        {
            _breathTimer.Stop();
            _digestTimer.Stop();
            _hoverOpenTimer.Stop();
            _hoverCloseTimer.Stop();
            HoverCardPopup.IsOpen = false;
            _breath?.Stop(this);
            _actPulse?.Stop(this);
        }

        // ── the breath ───────────────────────────────────────────────────

        /// <summary>One auto-reversing sine breath on the mark: scale 1→1.10
        /// and core opacity dip, 3s per half at calm. SpeedRatio carries the
        /// traffic signal (never below a 1.2s half — urgency, not panic).</summary>
        private void BuildBreath()
        {
            var half = new Duration(TimeSpan.FromSeconds(3));
            var ease = new SineEase { EasingMode = EasingMode.EaseInOut };

            _breath = new Storyboard { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever };

            var sx = new DoubleAnimation(1.0, 1.10, half) { EasingFunction = ease };
            Storyboard.SetTarget(sx, Breather);
            Storyboard.SetTargetProperty(sx, new PropertyPath("(RenderTransform).(ScaleTransform.ScaleX)"));
            _breath.Children.Add(sx);

            var sy = new DoubleAnimation(1.0, 1.10, half) { EasingFunction = ease };
            Storyboard.SetTarget(sy, Breather);
            Storyboard.SetTargetProperty(sy, new PropertyPath("(RenderTransform).(ScaleTransform.ScaleY)"));
            _breath.Children.Add(sy);

            var op = new DoubleAnimation(0.65, 1.0, half) { EasingFunction = ease };
            Storyboard.SetTarget(op, MarkCore);
            Storyboard.SetTargetProperty(op, new PropertyPath("Opacity"));
            _breath.Children.Add(op);
        }

        /// <summary>Act-state signature: the core's sharp double-pulse. Runs
        /// a few repeats, then the (red) breathing takes over as the signal.</summary>
        private void PlayActPulse()
        {
            var kf = new DoubleAnimationUsingKeyFrames();
            kf.KeyFrames.Add(new LinearDoubleKeyFrame(1.0, TimeSpan.Zero));
            kf.KeyFrames.Add(new LinearDoubleKeyFrame(0.30, TimeSpan.FromMilliseconds(180)));
            kf.KeyFrames.Add(new LinearDoubleKeyFrame(1.0, TimeSpan.FromMilliseconds(360)));
            kf.KeyFrames.Add(new LinearDoubleKeyFrame(0.30, TimeSpan.FromMilliseconds(540)));
            kf.KeyFrames.Add(new LinearDoubleKeyFrame(1.0, TimeSpan.FromMilliseconds(720)));
            Storyboard.SetTarget(kf, MarkCore);
            Storyboard.SetTargetProperty(kf, new PropertyPath("Opacity"));

            _actPulse = new Storyboard { RepeatBehavior = new RepeatBehavior(3) };
            _actPulse.Children.Add(kf);
            _actPulse.Begin(this, true);
        }

        private void BreathTick()
        {
            MeasureNow();

            // breath rate follows measured traffic: 3.0s half at quiet → 1.2s
            // half when the recent minute is busy. Subtle by design — the
            // user should feel the machine working, never see it fidget.
            var recentActivity = _allowedByMinute[59] + _allowedByMinute[58] + _allowedByMinute[57];
            var halfSeconds = Math.Max(1.2, 3.0 - recentActivity * 0.15);
            if (_breath != null && Math.Abs(_breath.SpeedRatio - 3.0 / halfSeconds) > 0.15)
                _breath.SpeedRatio = 3.0 / halfSeconds;

            // tone transitions
            if (_deniedRecent && !_inAct) EnterAct();
            else if (!_deniedRecent && _inAct) ExitAct();

            if (_held > 0) EnterWaiting(); else ExitWaiting();
        }

        // ── tone transitions ─────────────────────────────────────────────

        private void EnterAct()
        {
            _inAct = true;
            MarkCore.SetResourceReference(Shape.FillProperty, "AccentRedBrush");
            MarkGlow.SetResourceReference(Shape.FillProperty, "AccentRedBrush");
            PostureText.SetResourceReference(TextBlock.ForegroundProperty, "AccentRedBrush");
            PlayActPulse();
            if ((DateTime.Now - _lastSweep).TotalSeconds > 60) RunSweep();
            UpdatePosture();   // act words must not wait for the 15s digest
        }

        private void ExitAct()
        {
            _inAct = false;
            MarkCore.SetResourceReference(Shape.FillProperty, "AccentCyanBrush");
            MarkGlow.SetResourceReference(Shape.FillProperty, "AccentCyanBrush");
            PostureText.SetResourceReference(TextBlock.ForegroundProperty, "TextPrimaryBrush");
            _actPulse?.Stop(this);
            UpdatePosture();
        }

        private void EnterWaiting()
        {
            if (WaitingRing.Opacity > 0) return;
            WaitingRing.Opacity = 0.6;
            OrbitHost.Opacity = 1;
            var spin = new DoubleAnimation(0, 360, new Duration(TimeSpan.FromSeconds(4.5)))
            {
                RepeatBehavior = RepeatBehavior.Forever
            };
            OrbitRotate.BeginAnimation(RotateTransform.AngleProperty, spin);
        }

        private void ExitWaiting()
        {
            if (WaitingRing.Opacity == 0) return;
            WaitingRing.Opacity = 0;
            OrbitHost.Opacity = 0;
            OrbitRotate.BeginAnimation(RotateTransform.AngleProperty, null);
        }

        // ── the containment sweep ────────────────────────────────────────

        /// <summary>Your red bar — earned. One traversal per act transition,
        /// minuted apart; a red line crossing the horizon means something
        /// was contained *now*.</summary>
        private void RunSweep()
        {
            var w = HorizonCanvas.ActualWidth;
            if (w <= 0) return;

            _lastSweep = DateTime.Now;
            SweepBar.Opacity = 0.9;
            var da = new DoubleAnimation(0, w, new Duration(TimeSpan.FromMilliseconds(1400)))
            {
                EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseInOut }
            };
            da.Completed += (s, e) =>
                SweepBar.BeginAnimation(OpacityProperty,
                    new DoubleAnimation(0, new Duration(TimeSpan.FromMilliseconds(250))));
            SweepTranslate.BeginAnimation(TranslateTransform.XProperty, da);
        }

        // ── measurement ──────────────────────────────────────────────────

        /// <summary>Recompute the snapshot from real sources. The monitor's
        /// live table is the activity/denial feed; BlocksStore is the rule
        /// count. No table (monitor never started) = honest "standing by".</summary>
        private void MeasureNow()
        {
            Array.Clear(_allowedByMinute, 0, _allowedByMinute.Length);
            Array.Clear(_deniedByMinute, 0, _deniedByMinute.Length);

            _live = false;
            _connHour = 0;
            _deniedAttemptsHour = 0;
            _deniedRecent = false;

            var table = SvchostMonitorView.Current?.TrackedTable;
            if (table != null)
            {
                foreach (var row in table.Values)
                {
                    var seen = NormalizeAge(row.LastSeen);
                    if (seen.TotalHours >= 1) continue;

                    _connHour++;
                    var bucket = Math.Clamp(59 - (int)seen.TotalMinutes, 0, 59);
                    _allowedByMinute[bucket]++;
                    if (seen.TotalMinutes <= 2) _live = true;

                    if (row.BlockedAttempts > 0)
                    {
                        var hitUtc = row.LastBlockHitUtc;
                        var hitAge = DateTime.UtcNow - hitUtc;
                        if (hitAge.TotalMinutes is >= 0 and < 60)
                        {
                            _deniedAttemptsHour += row.BlockedAttempts;
                            var dBucket = Math.Clamp(59 - (int)hitAge.TotalMinutes, 0, 59);
                            _deniedByMinute[dBucket]++;
                            if (hitAge.TotalMinutes <= 2) _deniedRecent = true;
                        }
                    }
                }
            }

            _rules = BlocksStore.Records?.Count ?? 0;
        }

        /// <summary>LastSeen is written as local wall-clock in some paths and
        /// UTC in others; accept whichever reading lands inside a sane day.
        /// Outside both → beyond the horizon (2 days).</summary>
        private static TimeSpan NormalizeAge(DateTime dt)
        {
            var asLocal = DateTime.Now - dt;
            if (asLocal.TotalMinutes >= 0 && asLocal.TotalDays < 1) return asLocal;
            var asUtc = DateTime.UtcNow - dt;
            if (asUtc.TotalMinutes >= 0 && asUtc.TotalDays < 1) return asUtc;
            return TimeSpan.FromDays(2);
        }

        // ── the sentence and the card ────────────────────────────────────

        private void DigestTick()
        {
            MeasureNow();
            MeasureHeld();
            DrawHorizon();
            UpdatePosture();
            RebuildHoverCard();
            TryAnalystAsync();
        }

        /// <summary>The Tier-2 analyst pass: due when explicit chat consent is
        /// enabled, a readable API key exists, the last briefing is stale, and
        /// no failure backoff is running. Facts come from the same measured
        /// snapshot the posture reads — one truth, never two. Fire-and-forget:
        /// the presence never waits on the cloud, and a discarded response
        /// touches nothing the user sees.</summary>
        private async void TryAnalystAsync()
        {
            if (_analystInFlight) return;
            if (!ChatStore.HasApiKey()) return;
            var settings = ChatStore.Load();
            if (!settings.Consent) return;
            var apiKey = ChatStore.LoadApiKey();
            if (!AnalystService.IsPermitted(settings, apiKey)) return;

            var last = AnalystBriefingStore.Read();
            if (last != null && DateTime.UtcNow - last.ComposedUtc < AnalystInterval) return;
            if (DateTime.UtcNow - _lastAnalystAttempt < AnalystFailureBackoff) return;

            _analystInFlight = true;
            _lastAnalystAttempt = DateTime.UtcNow;
            try
            {
                var facts = new System.Text.Json.Nodes.JsonObject
                {
                    ["asOfUtc"] = DateTime.UtcNow.ToString("O"),
                    ["watchMinutes"] = 60,
                    ["connectionsSeen"] = _connHour,
                    ["deniedAttemptsLastHour"] = _deniedAttemptsHour,
                    ["deniedWithinTwoMinutes"] = _deniedRecent,
                    ["blockRules"] = _rules,
                    ["heldAsks"] = _held,
                    ["processesSeen"] = new System.Text.Json.Nodes.JsonArray(
                        NamesSeenLastHour(8).Select(n => (System.Text.Json.Nodes.JsonNode)n).ToArray())
                };
                var (prompt, _) = AnalystService.LoadPrompt();
                var result = await AnalystService.RunIfPermittedAsync(settings, apiKey, facts, prompt);
                if (result != null)
                {
                    AnalystBriefingStore.Write(result);
                    RebuildHoverCard();
                }
            }
            catch (AnalystRejectedException ex)
            {
                System.Diagnostics.Debug.WriteLine($"[analyst] discarded: {ex.Message}");
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[analyst] failed: {ex.Message}");
            }
            finally { _analystInFlight = false; }
        }

        /// <summary>Distinct process names seen talking in the window — the
        /// only identities the facts carry, capped: the analyst summarizes
        /// an hour, not a specimen collection.</summary>
        private System.Collections.Generic.IEnumerable<string> NamesSeenLastHour(int cap)
        {
            var table = SvchostMonitorView.Current?.TrackedTable;
            if (table == null) return Array.Empty<string>();
            return table.Values
                .Where(r => NormalizeAge(r.LastSeen).TotalHours < 1)
                .Select(r => r.ProcessName)
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(cap)
                .ToList();
        }

        /// <summary>Held asks live in the Light shell's gate (its tickets
        /// are in-memory, 90-second deadlines, user-driven ones exempt) —
        /// LightGate writes a snapshot to light_tickets.json on every
        /// mutation, and this is where the main app learns who is waiting.
        /// The ring is cosmetic: a missing or corrupt file reads as zero,
        /// never as a claim.</summary>
        private void MeasureHeld()
        {
            _held = 0;
            try
            {
                var path = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "AutoCommand", "light_tickets.json");
                if (!File.Exists(path)) return;
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                var nowUtc = DateTime.UtcNow;
                foreach (var t in doc.RootElement.EnumerateArray())
                {
                    if (t.TryGetProperty("expiresUtc", out var e) &&
                        DateTime.TryParse(e.GetString(), null,
                            System.Globalization.DateTimeStyles.RoundtripKind, out var exp) &&
                        exp.ToUniversalTime() > nowUtc)
                        _held++;
                }
            }
            catch { _held = 0; }
        }

        /// <summary>The posture is only ever a claim the data supports:
        /// act > watch > quiet > standing-by, in that order of honesty.</summary>
        private void UpdatePosture()
        {
            string text;
            if (_deniedRecent)
                text = "Contained — denied attempts right now.";
            else if (_deniedAttemptsHour > 0)
                text = $"{_deniedAttemptsHour} denied attempt{(_deniedAttemptsHour == 1 ? "" : "s")} in the last hour — all held.";
            else if (_held > 0)
                text = $"{_held} app{(_held == 1 ? "" : "s")} waiting for your answer — ask AutoCommand Light.";
            else if (_live)
                text = "All quiet. I'm watching.";
            else
                text = "Standing by — start the monitor and I'll watch.";

            // tone follows the words: red only for containment, amber for
            // waiting/watching, calm text otherwise
            if (_deniedRecent)
                PostureText.SetResourceReference(TextBlock.ForegroundProperty, "AccentRedBrush");
            else if (_deniedAttemptsHour > 0 || _held > 0)
                PostureText.SetResourceReference(TextBlock.ForegroundProperty, "AccentAmberBrush");
            else
                PostureText.SetResourceReference(TextBlock.ForegroundProperty, "TextPrimaryBrush");

            PostureText.Text = text;
            RootGrid.SetValue(AutomationProperties.NameProperty,
                $"Presence. {text} Hover for what was seen, click to look closer.");
        }

        /// <summary>The hover card: the quiet specifics. Two sentences, the
        /// counts, the stamp. Rendered inside an interactive Popup (not a
        /// ToolTip) so "See the whole day →" stays clickable and updates in
        /// place without flickering on the 15s digest tick.</summary>
        private void RebuildHoverCard()
        {
            HoverCardPanel.Children.Clear();

            var stamp = new TextBlock
            {
                Text = $"last hour · as of {DateTime.Now:HH:mm}",
                FontSize = 11,
                Margin = new Thickness(0, 0, 0, 6)
            };
            stamp.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondaryBrush");
            HoverCardPanel.Children.Add(stamp);

            var sentence = _deniedRecent
                ? "Denied attempts are arriving right now — everything is held."
                : _deniedAttemptsHour > 0
                    ? "Something kept trying to reach blocked places. Every attempt was stopped."
                    : _held > 0
                        ? $"{_held} app{(_held == 1 ? " is" : "s are")} waiting for your answer — held until you decide."
                        : _live
                            ? (_connHour == 0
                                ? "Nothing tried to leave."
                                : "Everything talking in the last hour is allowed — nothing was stopped.")
                            : "The monitor isn't running, so I can't say what happened.";
            var body = new TextBlock
            {
                Text = sentence,
                TextWrapping = TextWrapping.Wrap,
                FontSize = 13,
                MaxWidth = 300,
                Margin = new Thickness(0, 0, 0, 6)
            };
            body.SetResourceReference(TextBlock.ForegroundProperty, "TextPrimaryBrush");
            HoverCardPanel.Children.Add(body);

            // the analyst line, only when fresh — a stale briefing is
            // history, not posture; tone colors it by the same three words
            var briefing = AnalystBriefingStore.Read();
            if (AnalystBriefingStore.IsFresh(briefing))
            {
                var toneBrush = briefing.Tone == "act" ? "AccentRedBrush"
                    : briefing.Tone == "watch" ? "AccentAmberBrush"
                    : "AccentGreenBrush";
                var head = new TextBlock
                {
                    Text = $"Analyst: {briefing.Headline}",
                    TextWrapping = TextWrapping.Wrap,
                    FontSize = 12,
                    FontWeight = FontWeights.SemiBold,
                    MaxWidth = 300,
                    Margin = new Thickness(0, 0, 0, 4)
                };
                head.SetResourceReference(TextBlock.ForegroundProperty, toneBrush);
                HoverCardPanel.Children.Add(head);
                foreach (var line in briefing.Lines.Take(2))
                {
                    var bullet = new TextBlock
                    {
                        Text = "· " + line,
                        TextWrapping = TextWrapping.Wrap,
                        FontSize = 11,
                        MaxWidth = 300,
                        Margin = new Thickness(0, 0, 0, 3)
                    };
                    bullet.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondaryBrush");
                    HoverCardPanel.Children.Add(bullet);
                }
            }

            var counts = new TextBlock
            {
                Text = $"{_connHour} connections seen · {_held} waiting · {_deniedAttemptsHour} denied · {_rules} block rule{(_rules == 1 ? "" : "s")}",
                FontSize = 11,
                Margin = new Thickness(0, 0, 0, 8)
            };
            counts.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondaryBrush");
            HoverCardPanel.Children.Add(counts);

            var seeDay = new Button
            {
                Content = "See the whole day →",
                Padding = new Thickness(4, 2, 4, 2),
                HorizontalAlignment = HorizontalAlignment.Left,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Cursor = Cursors.Hand
            };
            seeDay.SetResourceReference(Control.ForegroundProperty, "AccentBlueBrush");
            seeDay.Click += (s, e) =>
            {
                HoverCardPopup.IsOpen = false;
                SeeMoreRequested?.Invoke();
            };
            HoverCardPanel.Children.Add(seeDay);
        }

        // ── the horizon ──────────────────────────────────────────────────

        /// <summary>Last 60 minutes, left = an hour ago, right = now. Gray
        /// ticks = connections seen; red ticks = denials. A nearly flat line
        /// IS the message: recording everything, nothing worth saying.</summary>
        private void DrawHorizon()
        {
            HorizonCanvas.Children.Clear();
            HorizonCanvas.Children.Add(SweepBar);

            var w = HorizonCanvas.ActualWidth;
            if (w <= 0) return;

            var baseline = new Rectangle
            {
                Width = w,
                Height = 1,
                Opacity = 0.45,
                Fill = (Brush)FindResource("TextSecondaryBrush")
            };
            Canvas.SetLeft(baseline, 0);
            Canvas.SetTop(baseline, HorizonCanvas.Height - 2);
            HorizonCanvas.Children.Add(baseline);

            var slot = w / 60.0;
            var tickWidth = Math.Max(2.0, slot * 0.55);

            for (var m = 0; m < 60; m++)
            {
                var x = m * slot + (slot - tickWidth) / 2;

                if (_allowedByMinute[m] > 0)
                {
                    var h = 2 + Math.Min(8, _allowedByMinute[m]);
                    var tick = new Rectangle
                    {
                        Width = tickWidth,
                        Height = h,
                        Opacity = 0.30,
                        Fill = (Brush)FindResource("TextSecondaryBrush"),
                        RadiusX = 1,
                        RadiusY = 1
                    };
                    Canvas.SetLeft(tick, x);
                    Canvas.SetTop(tick, HorizonCanvas.Height - 2 - h);
                    HorizonCanvas.Children.Add(tick);
                }

                if (_deniedByMinute[m] > 0)
                {
                    var h = 10 + Math.Min(8, _deniedByMinute[m]);
                    var tick = new Rectangle
                    {
                        Width = tickWidth + 1,
                        Height = h,
                        Opacity = 0.9,
                        Fill = (Brush)FindResource("AccentRedBrush"),
                        RadiusX = 1,
                        RadiusY = 1
                    };
                    Canvas.SetLeft(tick, x);
                    Canvas.SetTop(tick, HorizonCanvas.Height - 2 - h);
                    HorizonCanvas.Children.Add(tick);
                }
            }
        }

        // ── gestures ─────────────────────────────────────────────────────

        private void HoverSurface_MouseEnter(object sender, MouseEventArgs e)
        {
            _hoverCloseTimer.Stop();
            if (!HoverCardPopup.IsOpen) _hoverOpenTimer.Start();
        }

        private void HoverSurface_MouseLeave(object sender, MouseEventArgs e)
        {
            _hoverOpenTimer.Stop();
            _hoverCloseTimer.Start();
        }

        private void Root_Click(object sender, MouseButtonEventArgs e)
        {
            HoverCardPopup.IsOpen = false;
            SeeMoreRequested?.Invoke();
        }
    }
}

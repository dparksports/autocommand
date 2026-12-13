using System;
using System.IO;
using System.Windows.Threading;

namespace AutoCommand.Helpers
{
    /// <summary>
    /// The panic lease: "internet open for 10 minutes, then it re-arms
    /// itself." The lease survives the app closing — the expiry is written
    /// to %LOCALAPPDATA%\AutoCommand\panic_lease.txt (UTC ISO), and
    /// <see cref="StartWatching"/> re-arms anything that expired while the
    /// app was down (same contract as BlockGateService's startup sweep:
    /// the gate never silently stays open longer than it was granted).
    ///
    /// The re-enabling itself lives with the caller (MainWindow), which has
    /// the firewall service, the ledger and the refresh seams — this class
    /// only owns the clock and the honest state.
    /// </summary>
    public static class PanicLease
    {
        private static readonly string FilePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AutoCommand", "panic_lease.txt");

        private static DispatcherTimer _ticker;
        private static bool _watching;

        /// <summary>Raised once when the lease runs out (live tick or the
        /// startup sweep finding an expired lease). Subscribe before
        /// StartWatching so the while-closed case is covered.</summary>
        public static event Action Expired;

        public static DateTime? ExpiresUtc { get; private set; }

        public static bool Active => Remaining > TimeSpan.Zero;

        public static TimeSpan Remaining =>
            ExpiresUtc.HasValue
                ? ExpiresUtc.Value - DateTime.UtcNow
                : TimeSpan.Zero;

        public static void Begin(TimeSpan lease)
        {
            ExpiresUtc = DateTime.UtcNow + lease;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.WriteAllText(FilePath, ExpiresUtc.Value.ToString("O"));
            }
            catch { /* best-effort persistence — the in-memory lease still runs */ }
            EnsureTicker();
        }

        public static void Clear()
        {
            ExpiresUtc = null;
            try { File.Delete(FilePath); } catch { /* already gone */ }
        }

        /// <summary>Call once at startup (UI thread): picks up a persisted
        /// lease — counting down if live, firing <see cref="Expired"/> once
        /// if it lapsed while the app was closed. The persisted file is kept
        /// on disk until the subscriber calls <see cref="Clear"/> after rules
        /// are actually re-armed, so a transient startup failure retries on
        /// the next launch instead of leaving blocks silently off.</summary>
        public static void StartWatching()
        {
            if (_watching) return;
            _watching = true;

            if (!ExpiresUtc.HasValue && File.Exists(FilePath))
            {
                try
                {
                    if (DateTime.TryParse(File.ReadAllText(FilePath).Trim(), null,
                            System.Globalization.DateTimeStyles.RoundtripKind, out var parsed))
                        ExpiresUtc = parsed.ToUniversalTime();
                }
                catch { /* unreadable file = no lease */ }
            }

            if (ExpiresUtc.HasValue && Remaining <= TimeSpan.Zero)
            {
                // Lapsed while the app was down: clear the in-memory clock
                // and fire once; the subscriber deletes the file via Clear()
                // once firewall re-arming succeeds.
                ExpiresUtc = null;
                Expired?.Invoke();
                return;
            }

            EnsureTicker();
        }

        private static void EnsureTicker()
        {
            if (ExpiresUtc == null) return;
            if (_ticker == null)
            {
                _ticker = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
                _ticker.Tick += (s, e) =>
                {
                    if (ExpiresUtc.HasValue && Remaining <= TimeSpan.Zero)
                    {
                        ExpiresUtc = null;
                        _ticker.Stop();
                        Expired?.Invoke();
                    }
                };
            }
            _ticker.Start();
        }
    }
}

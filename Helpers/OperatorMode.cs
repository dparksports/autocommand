using System;
using System.IO;

namespace AutoCommand.Helpers
{
    /// <summary>
    /// One switch for the whole app: the destructive / plumbing-grade tools
    /// (kill process, consolidate rules, bulk restores, re-baselines) hide
    /// behind a Settings toggle, so the surfaces a novice sees match the
    /// promise — a guard who explains and blocks, not a firewall console.
    /// Operators flip it on and get every tool exactly where it used to be:
    /// nothing is removed, only hidden. Persisted under
    /// %LOCALAPPDATA%\AutoCommand like the other view prefs
    /// (tx_threshold.txt et al.) — best-effort, live state always applies.
    /// </summary>
    public static class OperatorMode
    {
        private static readonly string FilePath = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AutoCommand", "operator_mode.txt");

        private static bool _enabled;   // false = the plain-language view (default)
        private static bool _loaded;

        /// <summary>Raised after Set flips the mode, so open views can
        /// re-apply their visibilities live without a restart.</summary>
        public static event Action Changed;

        public static bool Enabled
        {
            get { EnsureLoaded(); return _enabled; }
        }

        public static void Set(bool enabled)
        {
            EnsureLoaded();
            if (_enabled == enabled) return;
            _enabled = enabled;
            try
            {
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(FilePath));
                File.WriteAllText(FilePath, enabled ? "1" : "0");
            }
            catch { /* persistence is best-effort — the live mode still applies */ }
            Changed?.Invoke();
        }

        private static void EnsureLoaded()
        {
            if (_loaded) return;
            _loaded = true;
            try { _enabled = File.ReadAllText(FilePath).Trim() == "1"; }
            catch { _enabled = false; }
        }
    }
}

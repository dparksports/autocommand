using System;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace AutoCommand.Helpers
{
    /// <summary>
    /// The panic view's two honest rungs, plus the DNS flush the restore
    /// path always needed. Deliberately dependency-free: raw TCP to
    /// 1.1.1.1:53 answers "does ANY packet leave this machine?" without
    /// touching DNS (which may be the broken thing), and a real lookup
    /// answers "can names resolve?" — together they separate "our blocks",
    /// "your DNS", and "your VPN/router/ISP" without probing anything
    /// beyond this machine's own egress.
    /// </summary>
    public static class NetworkRepair
    {
        /// <summary>Flush the Windows DNS cache — pinned to System32 and run
        /// off the UI thread so a slow ipconfig can never freeze the window
        /// (the app runs elevated from a portable folder; a bare "ipconfig"
        /// would resolve through the app/CWD first — both user-writable).
        /// Returns a plain-English note for the user.</summary>
        public static async Task<string> FlushDnsNoteAsync()
        {
            try
            {
                var exit = await Task.Run(() =>
                {
                    var psi = new System.Diagnostics.ProcessStartInfo(
                        System.IO.Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.System), "ipconfig.exe"),
                        "/flushdns")
                    {
                        CreateNoWindow = true,
                        UseShellExecute = false,
                        RedirectStandardOutput = true
                    };
                    using var p = System.Diagnostics.Process.Start(psi);
                    p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(5000))
                    {
                        // Timed out: kill the (elevated) child instead of
                        // leaving it running while reporting failure.
                        try { p.Kill(entireProcessTree: true); } catch { }
                        p.WaitForExit();
                        return -1;
                    }
                    return p.ExitCode;
                });
                return exit == 0
                    ? "The DNS cache was flushed automatically — no further steps needed."
                    : $"ipconfig /flushdns did not complete cleanly (exit {exit}); run it manually if sites still fail.";
            }
            catch (Exception ex)
            {
                return $"Could not flush DNS automatically ({ex.Message}); run  ipconfig /flushdns  manually.";
            }
        }

        /// <summary>Raw egress: TCP connect to 1.1.1.1:53 — no DNS involved.
        /// False means packets are not leaving at all (router/VPN/ISP, or a
        /// machine-wide firewall that isn't ours).</summary>
        public static async Task<bool> RawEgressAsync()
        {
            try
            {
                using var client = new TcpClient();
                var connect = client.ConnectAsync(IPAddress.Parse("1.1.1.1"), 53);
                var winner = await Task.WhenAny(connect, Task.Delay(4000));
                return winner == connect && client.Connected;
            }
            catch { return false; }
        }

        /// <summary>Name resolution: a plain HTTPS fetch with a short
        /// timeout. Depends on DNS working, so it can fail while
        /// <see cref="RawEgressAsync"/> succeeds.</summary>
        public static async Task<bool> NameResolutionAsync()
        {
            try
            {
                using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
                using var _ = await client.GetAsync(
                    "https://www.microsoft.com", HttpCompletionOption.ResponseHeadersRead);
                return true;
            }
            catch { return false; }
        }
    }
}

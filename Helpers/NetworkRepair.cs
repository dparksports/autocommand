using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace AutoCommand.Helpers
{
    /// <summary>
    /// The panic view's two honest rungs, plus the DNS flush the restore
    /// path always needed. Deliberately dependency-free: raw TCP to
    /// 1.1.1.1:53 answers "does ANY packet leave this machine?" without
    /// touching DNS (which may be the broken thing), and a direct OS DNS
    /// lookup answers "can names resolve?" without making an HTTP request
    /// to any vendor — together they separate "our blocks", "your DNS",
    /// and "your VPN/router/ISP".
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
        /// Uses cancellation rather than Task.WhenAny so a timed-out connect
        /// never leaves an unobserved faulted socket task. False means
        /// packets are not leaving at all (router/VPN/ISP, or a machine-wide
        /// firewall that isn't ours).</summary>
        public static async Task<bool> RawEgressAsync()
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Parse("1.1.1.1"), 53, cts.Token).ConfigureAwait(false);
                return client.Connected;
            }
            catch { return false; }
        }

        /// <summary>Name resolution: a direct OS DNS lookup with a short
        /// timeout (no HTTP/TLS request to a vendor host that the user may
        /// have intentionally blocked). Depends on DNS working, so it can
        /// fail while <see cref="RawEgressAsync"/> succeeds.</summary>
        public static async Task<bool> NameResolutionAsync()
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                var addrs = await Dns.GetHostAddressesAsync("one.one.one.one", cts.Token).ConfigureAwait(false);
                return addrs != null && addrs.Length > 0;
            }
            catch { return false; }
        }
    }
}

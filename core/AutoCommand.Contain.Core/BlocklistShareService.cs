using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace AutoCommand.Contain.Core
{
    // ── portable bundle schema (autocommand-blocklist-v1) ────────────────

    public sealed class SharedBlocklist
    {
        public const string CurrentSchema = "autocommand-blocklist-v1";

        [JsonPropertyName("schema")]
        public string Schema { get; set; } = CurrentSchema;

        [JsonPropertyName("exportedUtc")]
        public DateTime ExportedUtc { get; set; } = DateTime.UtcNow;

        [JsonPropertyName("title")]
        public string Title { get; set; } = "";

        [JsonPropertyName("note")]
        public string Note { get; set; } = "";

        [JsonPropertyName("domains")]
        public List<SharedDomainEntry> Domains { get; set; } = new();

        [JsonPropertyName("services")]
        public List<SharedServiceEntry> Services { get; set; } = new();

        [JsonPropertyName("apps")]
        public List<SharedAppEntry> Apps { get; set; } = new();

        [JsonPropertyName("ips")]
        public List<SharedIpEntry> Ips { get; set; } = new();

        [JsonIgnore]
        public int TotalCount =>
            (Domains?.Count ?? 0) + (Services?.Count ?? 0) + (Apps?.Count ?? 0) + (Ips?.Count ?? 0);
    }

    public sealed class SharedDomainEntry
    {
        [JsonPropertyName("domain")]
        public string Domain { get; set; } = "";

        [JsonPropertyName("note")]
        public string Note { get; set; } = "";
    }

    public sealed class SharedServiceEntry
    {
        [JsonPropertyName("serviceKey")]
        public string ServiceKey { get; set; } = "";

        [JsonPropertyName("displayName")]
        public string DisplayName { get; set; } = "";
    }

    public sealed class SharedAppEntry
    {
        [JsonPropertyName("exeName")]
        public string ExeName { get; set; } = "";

        [JsonPropertyName("note")]
        public string Note { get; set; } = "";
    }

    public sealed class SharedIpEntry
    {
        [JsonPropertyName("ip")]
        public string Ip { get; set; } = "";

        [JsonPropertyName("note")]
        public string Note { get; set; } = "";
    }

    public sealed class ExportBlocklistOptions
    {
        public string Title { get; set; } = "";
        public string Note { get; set; } = "";
        public bool IncludeDomains { get; set; } = true;
        public bool IncludeServices { get; set; } = true;
        public bool IncludeApps { get; set; } = true;
        /// <summary>Raw IPs are OFF by default: CDN IPs rotate by the minute,
        /// so portable lists travel best as domains + services + exe names.</summary>
        public bool IncludeIps { get; set; } = false;
        /// <summary>Paused blocks are OFF by default so half-tested rules
        /// don't accidentally ship to someone else.</summary>
        public bool IncludePaused { get; set; } = false;
    }

    public enum ImportItemStatus
    {
        /// <summary>New and safe — checked by default in the preview sheet.</summary>
        Ready = 0,
        /// <summary>Already blocked on this machine — unchecked and locked.</summary>
        AlreadyBlocked = 1,
        /// <summary>High-impact Windows service, critical image, or Microsoft
        /// infrastructure IP — unchecked by default with an explicit reason.</summary>
        Warning = 2,
        /// <summary>Dangerous or malformed (kernel image, svchost, path
        /// traversal, private/loopback IP, invalid hostname) — cannot apply.</summary>
        Refused = 3,
    }

    public sealed class ImportItemPlan
    {
        public string Kind { get; init; } = "";   // "domain" | "service" | "app" | "ip"
        public string Key { get; init; } = "";
        public string Note { get; init; } = "";
        public ImportItemStatus Status { get; init; }
        public string StatusReason { get; init; } = "";
        public bool DefaultSelected => Status == ImportItemStatus.Ready;
        public bool CanSelect => Status is ImportItemStatus.Ready or ImportItemStatus.Warning;
    }

    public sealed record BlocklistImportResult(
        int DomainsAdded,
        int ServicesAdded,
        int AppsBlockedLive,
        int AppsArmedDormant,
        int IpsAdded,
        int Skipped,
        int Failed);

    /// <summary>
    /// Portable, privacy-scrubbed blocklist sharing:
    ///
    ///   · Export produces a self-describing JSON bundle (autocommand-blocklist-v1)
    ///     that NEVER carries Windows usernames, local directory paths, or
    ///     non-public LAN/loopback IPs. App blocks strip down to bare exe
    ///     names; svchost.exe and kernel images are never exported; raw IPs
    ///     are opt-in and exclude domain-owned CDN edges.
    ///   · Import parses either the v1 bundle OR a raw domain-blocks.jsonl
    ///     file, evaluates every item offline against BlockGuard,
    ///     ServiceCatalog, IpClassifier, public-IP rules and path-traversal
    ///     guards, and returns a reviewable plan BEFORE touching any rule.
    ///   · Apply is additive and gap-fill only: already-blocked targets are
    ///     never overwritten or re-enabled, Refused items are always blocked
    ///     at the gate even if passed directly, apps found on disk are
    ///     blocked immediately, and absent apps arm AppBlockCoverageService's
    ///     dormant exe-name watcher.
    /// </summary>
    public static class BlocklistShareService
    {
        private const string SharedOrigin = "shared-import";

        // Matches safe Windows service short names: alphanumeric, dash,
        // underscore, dot, dollar — no path separators, whitespace, or shell chars.
        private static readonly Regex ValidServiceKeyRe =
            new(@"^[A-Za-z0-9._$-]{1,128}$", RegexOptions.Compiled);

        // Matches bare exe filenames only (no directory separators, no '..',
        // no drive letters, must end in .exe).
        private static readonly Regex ValidExeNameRe =
            new(@"^[A-Za-z0-9 ._()-]{1,120}\.exe$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        // Windows services whose block can break updates, TLS/auth, networking,
        // or the firewall itself — flagged as Warning and unchecked by default
        // on import (superset of ServiceCatalog's High-impact services +
        // SeedServices.txt's documented aggressive list).
        private static readonly HashSet<string> HighImpactServices = new(StringComparer.OrdinalIgnoreCase)
        {
            "wuauserv", "bits", "cryptsvc", "wlidsvc", "usosvc", "licensemanager",
            "netprofm", "wpnservice", "dnscache", "dhcp", "nlasvc", "bfe",
            "mpssvc", "eventlog", "rpcss", "winmgmt", "samss", "lsass", "netlogon",
            "lanmanworkstation", "lanmanserver",
        };

        private static readonly JsonSerializerOptions JsonWriteOptions = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        };

        private static readonly JsonSerializerOptions JsonReadOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        };

        // ── injectable test seams (null = real live services) ────────────
        internal sealed class ApplySeams
        {
            public Func<IEnumerable<(string Domain, string Note)>, string, int> ImportDomains;
            public Func<Task> SyncDomains;
            public Func<string, Task<int>> GetServiceState;
            public Func<string, string, Task<string>> AddServiceBlock;
            public Func<IEnumerable<string>, Dictionary<string, List<string>>> FindLiveCopies;
            public Func<string, string, Task<(int Created, int Updated)>> AddAppBlock;
            public Func<string, string, Task<(int Created, int Updated)>> AddIpBlock;
            public Action<BlockRecord, string> RecordLedger;
            public Action<string, string, string, string, string> AppendAuditEvent;
            public Func<Task> RefreshCoverage;
        }

        // ── EXPORT (pure, privacy-scrubbed) ──────────────────────────────

        /// <summary>Build a portable, privacy-scrubbed bundle from the given
        /// snapshots (no live COM calls inside this method so both UI and
        /// offline tests drive the exact same sanitizer).</summary>
        public static SharedBlocklist BuildExport(
            IEnumerable<DomainBlockSyncService.DomainBlock> domains,
            IEnumerable<BlockRecord> ledgerRecords,
            IEnumerable<BlockedTarget> liveInventory,
            ISet<string> domainOwnedIps,
            ExportBlocklistOptions options = null)
        {
            options ??= new ExportBlocklistOptions();
            var bundle = new SharedBlocklist
            {
                Schema = SharedBlocklist.CurrentSchema,
                ExportedUtc = DateTime.UtcNow,
                Title = TrimCap(options.Title, 120),
                Note = TrimCap(options.Note, 400),
            };

            var invList = (liveInventory ?? Array.Empty<BlockedTarget>()).ToList();
            var recList = (ledgerRecords ?? Array.Empty<BlockRecord>()).ToList();

            // Index live firewall state so we know whether a block is active.
            var invByKey = new Dictionary<string, BlockedTarget>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in invList)
                if (!string.IsNullOrEmpty(t.Key))
                    invByKey[t.Key] = t;

            // 1. Domains (always portable)
            if (options.IncludeDomains && domains != null)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in domains)
                {
                    if (d == null || !DomainBlockSyncService.IsValidDomain(d.Domain)) continue;
                    string norm = NormalizeDomain(d.Domain);
                    if (!seen.Add(norm)) continue;
                    bundle.Domains.Add(new SharedDomainEntry
                    {
                        Domain = norm,
                        Note = TrimCap(d.Note, 200),
                    });
                }
                bundle.Domains = bundle.Domains.OrderBy(x => x.Domain, StringComparer.OrdinalIgnoreCase).ToList();
            }

            // 2. Windows services (portable — from live AC-BLOCK-SVC inventory + svc ledger records)
            if (options.IncludeServices)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var t in invList.Where(x => string.Equals(x.Kind, "svc", StringComparison.OrdinalIgnoreCase)))
                {
                    if (!options.IncludePaused && t.EnabledRules <= 0) continue;
                    string sk = (t.Ip ?? "").Trim().ToLowerInvariant();
                    if (!IsValidServiceKey(sk) || !seen.Add(sk)) continue;
                    bundle.Services.Add(new SharedServiceEntry
                    {
                        ServiceKey = sk,
                        DisplayName = TrimCap(ServiceCatalog.DisplayNameFor(sk, ""), 120),
                    });
                }
                foreach (var r in recList.Where(x => string.Equals(x.Kind, "svc", StringComparison.OrdinalIgnoreCase)))
                {
                    if (!options.IncludePaused && string.Equals(r.Status, "off", StringComparison.OrdinalIgnoreCase))
                        continue;
                    string sk = (r.Key ?? "").Trim().ToLowerInvariant();
                    if (!IsValidServiceKey(sk) || !seen.Add(sk)) continue;
                    bundle.Services.Add(new SharedServiceEntry
                    {
                        ServiceKey = sk,
                        DisplayName = TrimCap(ServiceCatalog.DisplayNameFor(sk, r.SvcDisplayName), 120),
                    });
                }
                bundle.Services = bundle.Services.OrderBy(x => x.ServiceKey, StringComparer.OrdinalIgnoreCase).ToList();
            }

            // 3. Apps (bare exe filename ONLY — never full paths or usernames)
            if (options.IncludeApps)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                void TryAddApp(string pathOrName, string note, bool isActive)
                {
                    if (!options.IncludePaused && !isActive) return;
                    string exe = SanitizeExeName(pathOrName);
                    if (exe == null) return;
                    if (string.Equals(exe, "svchost.exe", StringComparison.OrdinalIgnoreCase)) return;
                    if (BlockGuard.Decide(exe, out _) == BlockGuard.Decision.Refuse) return;
                    if (!seen.Add(exe)) return;
                    bundle.Apps.Add(new SharedAppEntry
                    {
                        ExeName = exe,
                        Note = TrimCap(SanitizeNoteNoPaths(note), 200),
                    });
                }

                foreach (var r in recList.Where(x => string.Equals(x.Kind, "proc", StringComparison.OrdinalIgnoreCase)))
                {
                    string invKey = "app:" + (r.Key ?? "").Trim().ToLowerInvariant();
                    bool active = invByKey.TryGetValue(invKey, out var t)
                        ? t.EnabledRules > 0
                        : !string.Equals(r.Status, "off", StringComparison.OrdinalIgnoreCase);
                    string note = !string.IsNullOrWhiteSpace(r.SvcDisplayName) ? r.SvcDisplayName : r.ClassAtBlock;
                    TryAddApp(r.Key, note, active);
                }
                foreach (var t in invList.Where(x => string.Equals(x.Kind, "app", StringComparison.OrdinalIgnoreCase)))
                {
                    TryAddApp(t.AppPath ?? t.Target, t.Class, t.EnabledRules > 0);
                }
                bundle.Apps = bundle.Apps.OrderBy(x => x.ExeName, StringComparer.OrdinalIgnoreCase).ToList();
            }

            // 4. Raw IPs (opt-in only; public routable IPs only; skip domain-owned CDN edges)
            if (options.IncludeIps)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var owned = domainOwnedIps ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                void TryAddIp(string rawIp, string note, bool isActive)
                {
                    if (!options.IncludePaused && !isActive) return;
                    if (!TryNormalizePublicIp(rawIp, out string normIp)) return;
                    if (owned.Contains(normIp)) return;
                    if (!seen.Add(normIp)) return;
                    bundle.Ips.Add(new SharedIpEntry
                    {
                        Ip = normIp,
                        Note = TrimCap(SanitizeNoteNoPaths(note), 200),
                    });
                }

                foreach (var r in recList.Where(x => x.IsIp))
                {
                    string invKey = "ip:" + (r.Key ?? "").Trim().ToLowerInvariant();
                    bool active = invByKey.TryGetValue(invKey, out var t)
                        ? t.EnabledRules > 0
                        : !string.Equals(r.Status, "off", StringComparison.OrdinalIgnoreCase);
                    string note = !string.IsNullOrWhiteSpace(r.SvcDisplayName)
                        ? r.SvcDisplayName
                        : (!string.IsNullOrWhiteSpace(r.ClassAtBlock) ? r.ClassAtBlock : IpClassifier.Classify(r.Key));
                    TryAddIp(r.Key, note, active);
                }
                foreach (var t in invList.Where(x => string.Equals(x.Kind, "ip", StringComparison.OrdinalIgnoreCase)))
                {
                    TryAddIp(t.Ip ?? t.Target, t.Class, t.EnabledRules > 0);
                }
                bundle.Ips = bundle.Ips.OrderBy(x => x.Ip, StringComparer.OrdinalIgnoreCase).ToList();
            }

            return bundle;
        }

        public static string Serialize(SharedBlocklist bundle) =>
            JsonSerializer.Serialize(bundle ?? new SharedBlocklist(), JsonWriteOptions);

        /// <summary>Parse either an autocommand-blocklist-v1 JSON bundle or a
        /// raw domain-blocks.jsonl file (one JSON object per line with a
        /// "domain" field). Throws FormatException on unrecognized input.</summary>
        public static SharedBlocklist Parse(string text)
        {
            if (string.IsNullOrWhiteSpace(text))
                throw new FormatException("The blocklist file or clipboard text is empty.");

            string trimmed = text.Trim();

            // 1. Primary JSON bundle format
            try
            {
                using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    var root = doc.RootElement;
                    bool looksLikeBundle =
                        root.TryGetProperty("schema", out _) ||
                        root.TryGetProperty("domains", out _) ||
                        root.TryGetProperty("services", out _) ||
                        root.TryGetProperty("apps", out _) ||
                        root.TryGetProperty("ips", out _);
                    if (looksLikeBundle)
                    {
                        var bundle = JsonSerializer.Deserialize<SharedBlocklist>(trimmed, JsonReadOptions)
                            ?? new SharedBlocklist();
                        bundle.Domains ??= new();
                        bundle.Services ??= new();
                        bundle.Apps ??= new();
                        bundle.Ips ??= new();
                        if (!string.IsNullOrWhiteSpace(bundle.Schema) &&
                            !bundle.Schema.StartsWith("autocommand-blocklist-v", StringComparison.OrdinalIgnoreCase))
                        {
                            throw new FormatException($"Unsupported blocklist schema '{bundle.Schema}'.");
                        }
                        return bundle;
                    }
                }
            }
            catch (FormatException) { throw; }
            catch (JsonException) { /* fall through to JSONL check */ }

            // 2. Fallback: raw domain-blocks.jsonl (or SeedDomains.jsonl)
            var fallback = new SharedBlocklist
            {
                Schema = SharedBlocklist.CurrentSchema,
                Title = "Imported domain list",
            };
            int jsonlHits = 0;
            foreach (string rawLine in trimmed.Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                try
                {
                    using var ld = JsonDocument.Parse(line);
                    if (ld.RootElement.ValueKind != JsonValueKind.Object) continue;
                    string dom = null;
                    string note = "";
                    foreach (var p in ld.RootElement.EnumerateObject())
                    {
                        if (p.Name.Equals("domain", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                            dom = p.Value.GetString();
                        else if (p.Name.Equals("note", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                            note = p.Value.GetString() ?? "";
                    }
                    if (!string.IsNullOrWhiteSpace(dom))
                    {
                        fallback.Domains.Add(new SharedDomainEntry { Domain = dom.Trim(), Note = note });
                        jsonlHits++;
                    }
                }
                catch { /* skip non-JSON line */ }
            }
            if (jsonlHits > 0) return fallback;

            throw new FormatException(
                "Not a recognized AutoCommand blocklist (.acblocks.json or domain-blocks.jsonl).");
        }

        // ── IMPORT PLANNER (offline safety & dedup pass) ─────────────────

        public static List<ImportItemPlan> PlanImport(
            SharedBlocklist bundle,
            IEnumerable<DomainBlockSyncService.DomainBlock> existingDomains,
            IEnumerable<BlockRecord> existingLedger,
            IEnumerable<BlockedTarget> liveInventory)
        {
            var plan = new List<ImportItemPlan>();
            if (bundle == null) return plan;

            var existingDomSet = new HashSet<string>(
                (existingDomains ?? Array.Empty<DomainBlockSyncService.DomainBlock>())
                    .Where(d => d != null && !string.IsNullOrWhiteSpace(d.Domain))
                    .Select(d => NormalizeDomain(d.Domain)),
                StringComparer.OrdinalIgnoreCase);

            var existingSvcSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var existingAppSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var existingIpSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var r in existingLedger ?? Array.Empty<BlockRecord>())
            {
                if (string.IsNullOrWhiteSpace(r?.Key)) continue;
                if (r.IsIp) existingIpSet.Add(r.Key.Trim());
                else if (string.Equals(r.Kind, "svc", StringComparison.OrdinalIgnoreCase))
                    existingSvcSet.Add(r.Key.Trim().ToLowerInvariant());
                else
                {
                    string exe = Path.GetFileName(r.Key.Trim());
                    if (!string.IsNullOrEmpty(exe)) existingAppSet.Add(exe);
                }
            }
            foreach (var t in liveInventory ?? Array.Empty<BlockedTarget>())
            {
                if (t == null) continue;
                if (string.Equals(t.Kind, "svc", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(t.Ip))
                    existingSvcSet.Add(t.Ip.Trim().ToLowerInvariant());
                else if (string.Equals(t.Kind, "ip", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(t.Ip))
                    existingIpSet.Add(t.Ip.Trim());
                else if (string.Equals(t.Kind, "app", StringComparison.OrdinalIgnoreCase))
                {
                    string exe = Path.GetFileName((t.AppPath ?? t.Target ?? "").Trim());
                    if (!string.IsNullOrEmpty(exe)) existingAppSet.Add(exe);
                }
            }

            // 1. Domains
            var seenDom = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in bundle.Domains ?? new List<SharedDomainEntry>())
            {
                string raw = (d?.Domain ?? "").Trim();
                if (!DomainBlockSyncService.IsValidDomain(raw))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "domain",
                        Key = TrimCap(raw, 120),
                        Note = TrimCap(d?.Note, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "Not a valid DNS hostname.",
                    });
                    continue;
                }
                string norm = NormalizeDomain(raw);
                if (!seenDom.Add(norm)) continue;
                bool exists = existingDomSet.Contains(norm);
                plan.Add(new ImportItemPlan
                {
                    Kind = "domain",
                    Key = norm,
                    Note = TrimCap(d?.Note, 200),
                    Status = exists ? ImportItemStatus.AlreadyBlocked : ImportItemStatus.Ready,
                    StatusReason = exists ? "Already in your domain blocks (kept as-is)." : "DNS-synced domain block.",
                });
            }

            // 2. Services
            var seenSvc = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var s in bundle.Services ?? new List<SharedServiceEntry>())
            {
                string raw = (s?.ServiceKey ?? "").Trim();
                string key = raw.ToLowerInvariant();
                if (!IsValidServiceKey(key))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "service",
                        Key = TrimCap(raw, 120),
                        Note = TrimCap(s?.DisplayName, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "Invalid Windows service name.",
                    });
                    continue;
                }
                if (!seenSvc.Add(key)) continue;
                string display = ServiceCatalog.DisplayNameFor(key, s?.DisplayName);
                if (existingSvcSet.Contains(key))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "service",
                        Key = key,
                        Note = display,
                        Status = ImportItemStatus.AlreadyBlocked,
                        StatusReason = "Already has a service block rule (kept as-is).",
                    });
                    continue;
                }

                bool highImpact = HighImpactServices.Contains(key) ||
                    (ServiceCatalog.TryGet(key, out var info) && info.Impact == ServiceImpact.High);
                if (highImpact)
                {
                    string detail = ServiceCatalog.TryGet(key, out var ci) && !string.IsNullOrWhiteSpace(ci.Description)
                        ? ci.Description
                        : "Core Windows service — blocking it can disrupt updates, login, or networking.";
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "service",
                        Key = key,
                        Note = display,
                        Status = ImportItemStatus.Warning,
                        StatusReason = "High-impact service (unchecked by default): " + detail,
                    });
                }
                else
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "service",
                        Key = key,
                        Note = display,
                        Status = ImportItemStatus.Ready,
                        StatusReason = "Service-scoped outbound firewall block.",
                    });
                }
            }

            // 3. Apps (bare exe filenames only — path traversal and system hosts refused)
            var seenApp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var a in bundle.Apps ?? new List<SharedAppEntry>())
            {
                string raw = (a?.ExeName ?? "").Trim();
                if (!IsStrictBareExeName(raw))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = TrimCap(raw, 120),
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "Must be a bare .exe filename (no directory paths or '..').",
                    });
                    continue;
                }
                if (!seenApp.Add(raw)) continue;

                if (string.Equals(raw, "svchost.exe", StringComparison.OrdinalIgnoreCase))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = raw,
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "svchost.exe hosts dozens of Windows services — use a service-scoped block instead.",
                    });
                    continue;
                }

                var guard = BlockGuard.Decide(raw, out string guardText);
                if (guard == BlockGuard.Decision.Refuse)
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = raw,
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "Refused by BlockGuard (Windows kernel image).",
                    });
                    continue;
                }

                if (existingAppSet.Contains(raw))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = raw,
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.AlreadyBlocked,
                        StatusReason = "Already blocked or watched on this machine.",
                    });
                    continue;
                }

                if (guard == BlockGuard.Decision.Warn)
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = raw,
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.Warning,
                        StatusReason = "Critical Windows binary (unchecked by default): " +
                            (guardText?.Split('\n')[0] ?? "Blocking can disrupt sign-in."),
                    });
                }
                else
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "app",
                        Key = raw,
                        Note = TrimCap(a?.Note, 200),
                        Status = ImportItemStatus.Ready,
                        StatusReason = "Blocks installed copies now, or arms dormant watch if absent.",
                    });
                }
            }

            // 4. Raw IPs (public routable only; Microsoft/CDN flagged Warning)
            var seenIp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ipEntry in bundle.Ips ?? new List<SharedIpEntry>())
            {
                string raw = (ipEntry?.Ip ?? "").Trim();
                if (!TryNormalizePublicIp(raw, out string normIp))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "ip",
                        Key = TrimCap(raw, 120),
                        Note = TrimCap(ipEntry?.Note, 200),
                        Status = ImportItemStatus.Refused,
                        StatusReason = "Refused: not a public routable IP (loopback, LAN, link-local, or invalid).",
                    });
                    continue;
                }
                if (!seenIp.Add(normIp)) continue;

                if (existingIpSet.Contains(normIp))
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "ip",
                        Key = normIp,
                        Note = TrimCap(ipEntry?.Note, 200),
                        Status = ImportItemStatus.AlreadyBlocked,
                        StatusReason = "Already blocked on this machine.",
                    });
                    continue;
                }

                if (IpClassifier.IsMicrosoftInfra(normIp))
                {
                    string cls = IpClassifier.Classify(normIp);
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "ip",
                        Key = normIp,
                        Note = string.IsNullOrWhiteSpace(ipEntry?.Note) ? cls : TrimCap(ipEntry.Note, 200),
                        Status = ImportItemStatus.Warning,
                        StatusReason = $"Shared {cls} infrastructure (unchecked by default) — may affect Windows Update or sign-in.",
                    });
                }
                else
                {
                    plan.Add(new ImportItemPlan
                    {
                        Kind = "ip",
                        Key = normIp,
                        Note = string.IsNullOrWhiteSpace(ipEntry?.Note) ? IpClassifier.Classify(normIp) : TrimCap(ipEntry.Note, 200),
                        Status = ImportItemStatus.Ready,
                        StatusReason = "Public IP firewall block.",
                    });
                }
            }

            return plan;
        }

        // ── APPLY (guarded, gap-fill only) ───────────────────────────────

        public static Task<BlocklistImportResult> ApplyImportAsync(
            IEnumerable<ImportItemPlan> selectedItems,
            string listTitle = null) =>
            ApplyImportInternalAsync(selectedItems, listTitle, null);

        internal static async Task<BlocklistImportResult> ApplyImportInternalAsync(
            IEnumerable<ImportItemPlan> selectedItems,
            string listTitle,
            ApplySeams seams)
        {
            var items = (selectedItems ?? Array.Empty<ImportItemPlan>()).ToList();
            int domainsAdded = 0, servicesAdded = 0, appsLive = 0, appsDormant = 0, ipsAdded = 0, skipped = 0, failed = 0;

            string labelSuffix = string.IsNullOrWhiteSpace(listTitle) ? "" : $" ({TrimCap(listTitle, 60)})";

            var importDomains = seams?.ImportDomains
                ?? ((entries, origin) => DomainBlockSyncService.Instance.ImportSeedDomains(entries, origin));
            var syncDomains = seams?.SyncDomains
                ?? (() => DomainBlockSyncService.Instance.SyncAllAsync());
            var getSvcState = seams?.GetServiceState
                ?? (k => FirewallService.Instance.GetServiceBlockStateAsync(k));
            var addSvcBlock = seams?.AddServiceBlock
                ?? ((k, desc) => FirewallService.Instance.AddServiceBlockAsync(k, desc));
            var findLive = seams?.FindLiveCopies
                ?? (names => AppBlockCoverageService.FindLiveCopies(names));
            var addAppBlock = seams?.AddAppBlock
                ?? (async (path, desc) =>
                {
                    var r = await FirewallService.Instance.AddAppBlockAsync(path, desc);
                    return (r.Item1, r.Item2);
                });
            var addIpBlock = seams?.AddIpBlock
                ?? (async (ip, desc) =>
                {
                    var r = await FirewallService.Instance.AddIpBlockAsync(ip, desc);
                    return (r.Item1, r.Item2);
                });
            var recordLedger = seams?.RecordLedger
                ?? ((rec, origin) => BlocksStore.AddOrUpdate(rec, origin));
            var appendAudit = seams?.AppendAuditEvent
                ?? ((action, kind, key, detail, origin) => BlocksStore.LogFleet(action, detail, origin));
            var refreshCoverage = seams?.RefreshCoverage
                ?? (() => AppBlockCoverageService.Instance.RefreshCacheAsync());

            // Defense-in-depth: never apply Refused or AlreadyBlocked items
            // even if a caller passes them directly.
            var domainsToAdd = new List<(string Domain, string Note)>();
            var servicesToAdd = new List<ImportItemPlan>();
            var appsToAdd = new List<ImportItemPlan>();
            var ipsToAdd = new List<ImportItemPlan>();

            foreach (var item in items)
            {
                if (item == null || !item.CanSelect) { skipped++; continue; }
                switch (item.Kind)
                {
                    case "domain":
                        if (DomainBlockSyncService.IsValidDomain(item.Key))
                            domainsToAdd.Add((NormalizeDomain(item.Key), item.Note ?? ""));
                        else skipped++;
                        break;
                    case "service":
                        if (IsValidServiceKey(item.Key)) servicesToAdd.Add(item);
                        else skipped++;
                        break;
                    case "app":
                        if (IsStrictBareExeName(item.Key) &&
                            !string.Equals(item.Key, "svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                            BlockGuard.Decide(item.Key, out _) != BlockGuard.Decision.Refuse)
                            appsToAdd.Add(item);
                        else skipped++;
                        break;
                    case "ip":
                        if (TryNormalizePublicIp(item.Key, out _)) ipsToAdd.Add(item);
                        else skipped++;
                        break;
                    default:
                        skipped++;
                        break;
                }
            }

            // 1. Domains
            if (domainsToAdd.Count > 0)
            {
                try
                {
                    domainsAdded = importDomains(domainsToAdd, SharedOrigin);
                    skipped += Math.Max(0, domainsToAdd.Count - domainsAdded);
                }
                catch { failed += domainsToAdd.Count; }
            }

            // 2. Services
            foreach (var svc in servicesToAdd)
            {
                try
                {
                    int state = await getSvcState(svc.Key);
                    if (state != 0) { skipped++; continue; }
                    string desc = $"AutoCommand Shared List{labelSuffix} — {ServiceCatalog.DisplayNameFor(svc.Key, svc.Note)}";
                    await addSvcBlock(svc.Key, desc);
                    servicesAdded++;
                }
                catch { failed++; }
            }

            // 3. Apps (block any live copies on disk, or arm dormant watch)
            if (appsToAdd.Count > 0)
            {
                var foundMap = findLive(appsToAdd.Select(a => a.Key));
                foreach (var app in appsToAdd)
                {
                    try
                    {
                        var copies = foundMap != null && foundMap.TryGetValue(app.Key, out var list) && list != null
                            ? list
                            : new List<string>();
                        if (copies.Count > 0)
                        {
                            bool anyAdded = false;
                            foreach (string path in copies)
                            {
                                string desc = $"AutoCommand Shared List{labelSuffix} — {app.Key}";
                                await addAppBlock(path, desc);
                                recordLedger(new BlockRecord
                                {
                                    Kind = "proc",
                                    Key = path,
                                    ProcessName = app.Key,
                                    CreatedUtc = DateTime.UtcNow,
                                    StatusUtc = DateTime.UtcNow,
                                    Status = "on",
                                    SvcDisplayName = app.Note ?? "",
                                    ClassAtBlock = BlocksStore.ClassForPath(path),
                                    Origin = SharedOrigin,
                                    Attrib = "shared",
                                }, SharedOrigin);
                                anyAdded = true;
                            }
                            if (anyAdded) appsLive++;
                        }
                        else
                        {
                            // Program not installed here yet: record dormant entry so
                            // AppBlockCoverageService guards the exe name automatically.
                            recordLedger(new BlockRecord
                            {
                                Kind = "proc",
                                Key = app.Key,
                                ProcessName = app.Key,
                                CreatedUtc = DateTime.UtcNow,
                                StatusUtc = DateTime.UtcNow,
                                Status = "on",
                                SvcDisplayName = app.Note ?? "",
                                ClassAtBlock = "Application (shared · dormant)",
                                Origin = SharedOrigin,
                                Attrib = "shared",
                            }, SharedOrigin);
                            appsDormant++;
                        }
                    }
                    catch { failed++; }
                }
            }

            // 4. Public IPs
            foreach (var ip in ipsToAdd)
            {
                try
                {
                    if (!TryNormalizePublicIp(ip.Key, out string normIp)) { skipped++; continue; }
                    string desc = $"AutoCommand Shared List{labelSuffix} — {normIp}" +
                                  (string.IsNullOrWhiteSpace(ip.Note) ? "" : $" ({ip.Note})");
                    await addIpBlock(normIp, desc);
                    recordLedger(new BlockRecord
                    {
                        Kind = "ip",
                        Key = normIp,
                        ProcessName = "",
                        CreatedUtc = DateTime.UtcNow,
                        StatusUtc = DateTime.UtcNow,
                        Status = "on",
                        SvcDisplayName = ip.Note ?? "",
                        ClassAtBlock = IpClassifier.Classify(normIp),
                        Origin = SharedOrigin,
                        Attrib = "shared",
                    }, SharedOrigin);
                    ipsAdded++;
                }
                catch { failed++; }
            }

            if (domainsAdded > 0)
                _ = Task.Run(async () => { try { await syncDomains(); } catch { } });

            if (appsLive > 0 || appsDormant > 0)
                try { await refreshCoverage(); } catch { }

            int totalApplied = domainsAdded + servicesAdded + appsLive + appsDormant + ipsAdded;
            if (totalApplied > 0)
            {
                appendAudit("imported", "-", "-",
                    $"shared blocklist{labelSuffix}: {domainsAdded} domain(s), {servicesAdded} service(s), " +
                    $"{appsLive} live app(s), {appsDormant} dormant watch(es), {ipsAdded} IP(s)",
                    SharedOrigin);
            }

            return new BlocklistImportResult(
                domainsAdded, servicesAdded, appsLive, appsDormant, ipsAdded, skipped, failed);
        }

        // ── validation & sanitization helpers ────────────────────────────

        public static bool IsValidServiceKey(string key) =>
            !string.IsNullOrWhiteSpace(key) && ValidServiceKeyRe.IsMatch(key.Trim());

        /// <summary>Accepts ONLY a bare exe filename — rejects slashes,
        /// drive letters, parent traversal (".."), or non-.exe strings.</summary>
        public static bool IsStrictBareExeName(string candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return false;
            string s = candidate.Trim();
            if (s.Contains('\\') || s.Contains('/') || s.Contains(':') || s.Contains(".."))
                return false;
            return ValidExeNameRe.IsMatch(s);
        }

        /// <summary>Extracts a safe bare exe filename from a full path or name
        /// during export; returns null if the result is not a strict exe name.</summary>
        public static string SanitizeExeName(string pathOrName)
        {
            if (string.IsNullOrWhiteSpace(pathOrName)) return null;
            string trimmed = pathOrName.Trim().Trim('"');
            // Split on both Windows and POSIX separators so any path prefix
            // (including C:\Users\<name>\...) is always stripped.
            int idx = trimmed.LastIndexOfAny(new[] { '\\', '/' });
            string leaf = idx >= 0 ? trimmed[(idx + 1)..] : trimmed;
            return IsStrictBareExeName(leaf) ? leaf : null;
        }

        /// <summary>True only for publicly routable unicast IPv4 or IPv6
        /// addresses. Refuses loopback, RFC1918 private LAN, CGNAT, link-local,
        /// ULA, multicast, unspecified, and broadcast addresses.</summary>
        public static bool TryNormalizePublicIp(string raw, out string normalized)
        {
            normalized = null;
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string s = raw.Trim();
            // Reject CIDR ranges or port suffixes — single host IPs only.
            if (s.Contains('/') || !IPAddress.TryParse(s, out var addr)) return false;

            if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
            if (IPAddress.IsLoopback(addr) || addr.Equals(IPAddress.Any) ||
                addr.Equals(IPAddress.IPv6Any) || addr.Equals(IPAddress.Broadcast))
                return false;

            byte[] b = addr.GetAddressBytes();
            if (addr.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 0) return false;                                     // 0.0.0.0/8
                if (b[0] == 10) return false;                                    // 10.0.0.0/8 (RFC1918)
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false;      // 100.64.0.0/10 (CGNAT)
                if (b[0] == 127) return false;                                   // 127.0.0.0/8 (loopback)
                if (b[0] == 169 && b[1] == 254) return false;                    // 169.254.0.0/16 (link-local)
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;       // 172.16.0.0/12 (RFC1918)
                if (b[0] == 192 && b[1] == 168) return false;                    // 192.168.0.0/16 (RFC1918)
                if (b[0] >= 224) return false;                                   // multicast + reserved
                normalized = addr.ToString();
                return true;
            }
            if (addr.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                if (addr.IsIPv6LinkLocal || addr.IsIPv6Multicast || addr.IsIPv6SiteLocal) return false;
                if ((b[0] & 0xFE) == 0xFC) return false;                         // fc00::/7 (ULA)
                normalized = addr.ToString();
                return true;
            }
            return false;
        }

        private static string NormalizeDomain(string domain) =>
            domain.Trim().TrimEnd('.').ToLowerInvariant();

        private static string TrimCap(string s, int max)
        {
            if (string.IsNullOrWhiteSpace(s)) return "";
            string t = s.Trim();
            return t.Length <= max ? t : t[..max];
        }

        /// <summary>Ensure exported notes cannot accidentally carry a drive
        /// path (e.g. a fallback display string containing C:\Users\...).</summary>
        private static string SanitizeNoteNoPaths(string note)
        {
            if (string.IsNullOrWhiteSpace(note)) return "";
            string t = note.Trim();
            if (t.Contains(@":\", StringComparison.Ordinal) || t.Contains(@"\\", StringComparison.Ordinal))
                return "";
            return t;
        }
    }
}

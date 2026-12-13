# AutoCommand privacy policy

**The short version: AutoCommand collects nothing about you and reports to
no one on its own. Not at startup, not on a timer, not "anonymized" — the
one exception is a count you have to opt into, spelled out below.** The only
automatic outbound traffic is questions to *public directories* — when the
monitor sees an IP it cannot identify locally, it asks public RDAP
registries (over HTTPS) which organization owns that address. The registry
sees the queried IP and nothing else; no identifier, no behavior, no
payload of yours. The full list of outbound lookups is
[below](#network-lookups-spelled-out).

The only exception is a **voluntary, opt-in install count**. If — and only
if — you clicked **"Yes, count me in"** in the dialog the app showed you,
the app sends the following, at most once per day:

| Field | Value | Why |
|---|---|---|
| `a` | `"autocommand"` | Which app |
| `v` | Build date, compact (e.g. `261015`) | Day-level track of which builds people run |
| `o` | Windows build (e.g. `10.0.26300`) | Know which builds to support |
| `i` | A random install id (32 hex chars) | Count *unique installs*, not launches |

**The only identifier in the count is that random id — a number the app
invents on your machine.** It is a fresh `Guid` generated locally and stored
in the count's own registry key. It is *not* derived from your hardware,
your Windows account, your install folder, or your IP address, and the
server never stores anything alongside it that could connect it to a
person. Its one job: make repeated launches and reinstalls count once
instead of once a day.

**What this count is not:** no hostnames, no process names, no connection
data, no behavioral events, and nothing about anything you do inside the app.

**Your IP address is never read, stored, or forwarded by AutoCommand's
counting code.** The receiving server (a Cloudflare Worker; code public in
this repository under `telemetry/`) learns only the country code Cloudflare
itself derives at the network edge. Its entire database is: one row per
random id (app, country, first-seen day), one row per id per active day
(app, country, version), and the older daily-total table from before the id
existed. A leak of it reveals counts and random numbers — nothing about any
person. The spec, worker code, and schema are public in the repository's
`telemetry/` folder: verify, don't trust.

**Changing your mind:** delete the registry key
`HKEY_CURRENT_USER\Software\AutoCommand\UsagePing` (or set its `Consent`
value to `no`). That withdraws consent permanently **and erases your random
id**. If you ever opt back in, the app invents a brand-new id with no
connection to the old one — nothing survives to be re-linked. Uninstalling
the app removes the settings with it.

**The legal posture, honestly.** Because the id is pseudonymous, we treat
it as personal data and build to the standards the major privacy laws set
for such data: it is sent only after an informed opt-in (GDPR-style
consent), it is the minimum needed to count (data minimization), the dialog
and this page disclose exactly what is sent (transparency), and withdrawing
erases it for good (right to erasure). There is no sale or sharing as those
words are used by CCPA/CPRA-style laws, and no cross-context profiling.
That is a design claim, not legal advice: we believe the count meets what
GDPR/UK GDPR, CCPA/CPRA, LGPD, PIPEDA and similar regimes require for data
of this kind — and the code that proves every sentence on this page is
public.

**Everything else the app stores** stays on your machine, in readable files
listed in the [Technical Notes](TECHNICAL_NOTES.md).

**Network lookups, spelled out.** Features that reach the internet send only
what each feature needs:

- **IP ownership (automatic, HTTPS only):** destination IPs the local
  classifier cannot identify are looked up at public RDAP registries
  (IANA-routed, e.g. rdap.org) so rows can say "Akamai" or "Gcore" instead
  of a bare address. The registry learns the queried IP; that is the entire
  payload. (An earlier build also used the free HTTP endpoint of
  ip-api.com — that cleartext sender has been removed.)
- **Sysmon install (only when you click Install):** Sysmon64.exe downloads
  from live.sysinternals.com over HTTPS and must pass a full Microsoft
  Authenticode verification (digest + signer chain) before it is ever run.
- **Secure-boot DBX remediation (only from the Shields Up tab):** the
  revocation-list blob downloads from Microsoft's
  `secureboot_objects` repository on raw.githubusercontent.com over HTTPS.
- **Ask AutoCommand & Presence briefings (off by default, opt-in only):**
  only after you accept the consent dialog and enter your own API key, your
  chat prompts and tool answers — plus, while enabled, a periodic (~6h)
  Presence briefing from the last hour's bounded counts — travel over HTTPS
  to the GLM endpoint you chose (Z.ai / Zhipu / custom). Unticking consent
  stops both chat and periodic briefings immediately.
- **Restore Internet connectivity ladder (only when you open the Panic
  window):** runs a 4-second raw TCP check to `1.1.1.1:53` and a direct OS
  DNS lookup for `one.one.one.one` (no HTTP request, no identifier) to tell
  you whether connectivity broke at our rules, your DNS, or upstream.

No lookup carries a user or hardware identifier, and unless you explicitly
opt into Ask AutoCommand, no feature sends any captured content (bodies,
keys, hostnames, process names) anywhere.

**BITS Transfers tab, spelled out.** It watches what Windows itself records
about Background Intelligent Transfer jobs (the Bits-Client event log and the
read-only COM queue) and stores that metadata locally. Two things it does
touch go one step further, so the rules are explicit:

- **Delivered files are hashed (size + SHA-256) automatically** when a job
  completes — the same class of local-only metadata Sysmon produces for every
  binary. No file bytes are kept.
- **File *content* is shown only when you click "Preview content"** on a
  specific file — one explicit action per file, rendered in a read-only
  window, in memory only. Content is never written to disk, never included in
  any export, and never sent anywhere.

Everything the tab persists (`%LOCALAPPDATA%\AutoCommand\bits\`) is job
metadata only, in the readable files the Technical Notes list.

**Cadence tab (typing counts), spelled out.** The Cadence tab can show how
your typing cadence relates to DiagTrack's hourly transmit cadence — and it
is built so the privacy question has exactly one answer:

- **Off by default, and off means nothing.** Until you flip the toggle in
  the tab, no keyboard listener exists, no counter runs, no file is written.
  Nothing is read back after you decline.
- **Counts only, never content.** When you opt in, a low-level keyboard
  hook increments a single number on each key-press. The key you pressed is
  never read by AutoCommand's code, never stored, never compared — there is
  no per-keystroke record of any kind, only `{local day → 24 hourly counts}`.
- **Local only, 8 days.** The counts live in
  `%LOCALAPPDATA%\AutoCommand\key-cadence.json` on your machine. Nothing
  about them (or anything else in this feature) is ever sent anywhere.
- **Consent state** is readable policy:
  `HKEY_CURRENT_USER\Software\AutoCommand\KeyCadence` (`Consent` =
  `ask|yes|no`). Turning the toggle off stops counting immediately; you are
  asked whether to also delete the stored counts (purge = the file is gone).
- **What the tab shows besides counts:** DiagTrack's hourly packet and
  session counts, derived locally from the same on-machine Sysmon archive
  every other tab reads. The correlation verdict is computed locally with a
  fixed rule (rank correlation bands documented in the view's code) — no
  model, no cloud, no inference service.

Contact: SECURITY.md lists how to reach the maintainer.

© 2026 Dan Park, magicpoint.ai

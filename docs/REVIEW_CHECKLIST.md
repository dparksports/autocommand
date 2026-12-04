# Branch review checklist — `ux/plain-language-front-door`

> **Update:** the branch now cross-compiles clean on macOS
> (`dotnet build -p:EnableWindowsTargeting=true` — app + Light shell, 0
> warnings) and `tests/AnalystSelfTest` **runs and passes 24/24 on macOS**
> (`dotnet run -p:EnableWindowsTargeting=true --project tests/AnalystSelfTest`).
> The items below are the *runtime* passes that still need a real Windows
> session: visuals, theming, engine behavior against a live firewall.

Original scope: commit `47dbc74` (plain-language monitor + operator mode),
`1c70bd2` (PresenceView), `ddb59d1` (panic stack), `01c8287` (held-asks
ring), `8a4e56d` (case files), `1ebb06e` (verb closure), `c15ff35` (compile
fix), analyst bucket (AnalystService + prompt asset + self-test).

## 1. Build gate

```
dotnet build AutoCommand.csproj -c Debug
```

Watch for:

- [ ] `SvchostMonitorItem.LastBlockHitUtc` (new F# member, RowModel.fs) compiles
- [ ] `ProjectReference → product\AutoCommand.Light.Core` resolves from
      `net10.0-windows10.0.19041.0` (Light.Core targets versionless
      `net10.0-windows` — expected compatible, never tested)
- [ ] XAML event wire-up `SeeMoreRequested="PresenceTab_SeeMore"` generates
      the handler hook (parameterless void matching `Action`)
- [ ] `RowVerdictConverter`'s `is not SvchostMonitorItem` pattern + F#
      property access compiles (`HostedServicesCsv`, `WslNote` nullability)

## 2. Presence (new landing tab)

- [ ] App opens on Presence: breathing mark, posture sentence, horizon
- [ ] Monitor not started → posture says "Standing by…" (never "all quiet")
- [ ] Start Monitor → "All quiet. I'm watching."; breath quickens subtly
      under traffic; gray ticks appear on the horizon
- [ ] Hover → card (sentences + counts + "as of" stamp); "See the whole
      day →" lands on the live feed; clicking the mark does the same
- [ ] Block something that fights back → red posture, double-pulse, one
      sweep traversal (max 1/min), red horizon ticks at the right minute
- [ ] Verify against Light/Dark themes; resize window (horizon redraws)

## 3. Monitor changes (commit 1)

- [ ] "What is it?" column shows VerdictChip labels ("Windows desktop",
      "Your browser", service names, "Unknown · first seen …"), tones color
      red/amber correctly
- [ ] "When" column shows HH:mm:ss.fff; sorting still works (sorts by
      LastSeen); tooltip shows the relative time
- [ ] "Advanced columns" toggle collapses/reopens Tx/Rx columns;
      remembered across launches (`advanced_columns.txt`)
- [ ] Ignored/Blocked badges: gray at zero, red when non-zero
- [ ] Subtitle is the plain sentence; mechanics moved to tooltip

## 4. Operator mode

- [ ] Settings → Appearance → "Operator mode" toggle persists
      (`operator_mode.txt` under %LOCALAPPDATA%\AutoCommand)
- [ ] Off (default): hidden — Force Save CSV, USN deep scan, Kill process
      (monitor); mass pause/restore (Blocks); consolidate/dedupe/RDAP-
      verify/drop-logging/mass restores (rules window); re-baseline/
      rename/pause auto-fix (firewall tab)
- [ ] On: everything returns, live, no restart

## 5. Theme + a11y

- [ ] No `#E5534B`-family hexes remain in themed surfaces (MatrixRain's
      own palette is intentionally untouched)
- [ ] 🚑 Restore Internet reads larger/semi-bold in the status bar
- [ ] Narrator (or Accessibility Insights) sees names on burger, Review,
      Restore Internet, and the presence root

## 6. Analyst (Tier-2 briefings)

- [ ] `tests/AnalystSelfTest` — already 24/24 on macOS; re-run on Windows
      anyway (`dotnet run -p:EnableWindowsTargeting=true --project tests/AnalystSelfTest`)
- [ ] With a real Z.ai key saved (Ask AutoCommand → settings): within ~6h
      the presence hover card gains an "Analyst: …" line, tone-colored
- [ ] Without a key: no analyst line, no errors — the local sentence stands
- [ ] User override: edit `%LOCALAPPDATA%\AutoCommand\analyst-prompt.md` →
      next briefing follows the amended rules (visible in the request)
- [ ] Held ask in Light → main app presence shows the amber ring within a
      refresh tick and "N apps waiting for your answer"
- [ ] Panic lease: restore → countdown → auto re-arm; close the app
      mid-lease → next launch re-arms immediately

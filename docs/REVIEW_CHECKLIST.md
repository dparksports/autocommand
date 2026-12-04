# Branch review checklist — `ux/plain-language-front-door`

This branch was authored without a Windows build environment (WPF cannot
compile off-Windows), so **every item below must be verified on a Windows
box before merge**. Two commits: `47dbc74` (plain-language monitor +
operator mode) and `1c70bd2` (PresenceView).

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

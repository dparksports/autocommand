using System;
using System.Globalization;
using System.Windows.Data;

using AutoCommand.Engines.Watch;
using AutoCommand.Light.Core;

namespace AutoCommand.Converters
{
    /// <summary>
    /// Row → plain-English verdict, shared verbatim with the Light shell's
    /// grid (product/AutoCommand.Light.Core/VerdictChip.cs): blocked →
    /// suspicious identity → svchost service → WSL → browser → known
    /// Windows piece → honest Unknown. Binds to the whole row
    /// ({Binding Converter=...}); ConverterParameter picks the piece:
    /// "chip" (the label), "detail" (the one-line explanation) or "tone"
    /// ("ok" | "watch" | "act", for style triggers). The mapping itself is
    /// never duplicated here — this is a thin adapter over ChipFacts, so
    /// both shells answer "what IS this?" with the same voice.
    /// </summary>
    public sealed class RowVerdictConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is not SvchostMonitorItem row) return "";
            var facts = new ChipFacts(
                row.ProcessName,
                row.IsSvchost,
                row.HostedServicesCsv,
                row.IdentitySuspicious,
                row.IsWslFamily,
                row.WslNote,
                row.HasExited,
                row.FirstSeenUtc,
                row.IsIpBlocked,
                row.IsProcessBlocked,
                row.ImagePath ?? "");
            var (chip, detail, tone) = VerdictChip.Map(facts);
            return parameter switch
            {
                "detail" => detail,
                "tone" => tone,
                _ => chip,
            };
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            => throw new NotSupportedException();
    }

    /// <summary>DateTime → "HH:mm:ss.fff". The monitor's promise is "who and
    /// what, to the millisecond" — the When column shows it outright, and
    /// the friendly relative time ("3s ago") moves to the cell tooltip.
    /// Rows never seen talking render an em dash, never a fake 00:00:00.</summary>
    public sealed class MsTimeConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
            => value is DateTime dt && dt > DateTime.MinValue
                ? dt.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)
                : "—";

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            => throw new NotSupportedException();
    }
}

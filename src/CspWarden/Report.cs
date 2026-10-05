using System.Globalization;
using System.Text;
using System.Text.Json;

namespace CspWarden;

/// <summary>The result of a check run: the policies read, what was wrong with them, and inputs that failed.</summary>
public sealed record Result(IReadOnlyList<Policy> Policies, IReadOnlyList<Finding> Findings, IReadOnlyList<string> Errors);

public static class Report
{
    private static readonly Severity[] Order = [Severity.High, Severity.Medium, Severity.Low];

    public static string Label(Severity s) => s.ToString().ToLowerInvariant();

    public static string Summary(Result r)
    {
        ArgumentNullException.ThrowIfNull(r);
        var parts = Order.Select(s => (s, n: r.Findings.Count(f => f.Severity == s)))
            .Where(x => x.n > 0)
            .Select(x => string.Create(CultureInfo.InvariantCulture, $"{x.n} {Label(x.s)}"))
            .ToList();
        return string.Create(CultureInfo.InvariantCulture,
            $"{r.Findings.Count} finding(s): {(parts.Count == 0 ? "none" : string.Join(", ", parts))}, in {r.Policies.Count} polic{(r.Policies.Count == 1 ? "y" : "ies")}");
    }

    public static string Terminal(Result r, bool brief)
    {
        ArgumentNullException.ThrowIfNull(r);
        var sb = new StringBuilder();
        foreach (var group in r.Findings.GroupBy(f => f.Origin))
        {
            var policy = r.Policies.First(p => p.Origin == group.Key);
            sb.Append(CultureInfo.InvariantCulture, $"{group.Key}{(policy.ReportOnly ? " (report-only)" : "")}\n");
            if (!brief)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {Truncate(policy.Text.Trim(), 110)}\n");
            }
            foreach (var f in group)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {Label(f.Severity).ToUpperInvariant(),-7} {f.Rule}  {f.Message}\n");
                if (!brief)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"          fix: {Rules.ById(f.Rule)?.Fix}\n");
                }
            }
            sb.Append('\n');
        }
        sb.Append(Summary(r)).Append('\n');
        return sb.ToString();
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public static string Json(Result r)
    {
        ArgumentNullException.ThrowIfNull(r);
        var doc = new
        {
            policies = r.Policies.Select(p => new
            {
                origin = p.Origin,
                reportOnly = p.ReportOnly,
                meta = p.FromMeta,
                text = p.Text.Trim(),
                directives = p.Directives.Select(d => new { name = d.Name, sources = d.Sources.Select(s => s.Text) }),
            }),
            findings = r.Findings.Select(f => new
            {
                rule = f.Rule,
                name = Rules.ById(f.Rule)?.Name,
                severity = Label(f.Severity),
                origin = f.Origin,
                directive = f.Directive,
                message = f.Message,
                fix = Rules.ById(f.Rule)?.Fix,
            }),
            errors = r.Errors,
        };
        return JsonSerializer.Serialize(doc, Indented) + "\n";
    }
}

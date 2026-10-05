using System.Text.RegularExpressions;

namespace CspWarden;

/// <summary>What a token in a directive's value is, as a browser reads it.</summary>
public enum SourceKind
{
    /// <summary>A quoted keyword such as 'self' or 'unsafe-inline'.</summary>
    Keyword,
    /// <summary>'nonce-…'.</summary>
    Nonce,
    /// <summary>'sha256-…', 'sha384-…', 'sha512-…'.</summary>
    Hash,
    /// <summary>A scheme on its own: https:, data:, blob:.</summary>
    Scheme,
    /// <summary>A host, with or without scheme, port and path.</summary>
    Host,
    /// <summary>A bare *.</summary>
    Wildcard,
    /// <summary>A keyword written without quotes, which a browser reads as a host name.</summary>
    UnquotedKeyword,
    /// <summary>The name of another directive: a missing semicolon.</summary>
    DirectiveName,
    /// <summary>A quoted token that is no keyword, nonce or hash. Browsers ignore it.</summary>
    Invalid,
}

/// <summary>One token of a directive's value.</summary>
public sealed record Source(string Text, SourceKind Kind)
{
    /// <summary>The keyword without quotes, lower-cased, for <see cref="SourceKind.Keyword"/>.</summary>
    public string Keyword => Text.Trim('\'').ToLowerInvariant();

    public bool IsKeyword(string keyword) => Kind == SourceKind.Keyword && Keyword == keyword;
}

/// <summary>A directive: the first occurrence of its name in a policy.</summary>
public sealed record Directive(string Name, IReadOnlyList<Source> Sources);

/// <summary>A parsed policy, read as the CSP Level 3 "parse a serialized CSP" algorithm reads it.</summary>
public sealed partial class Policy
{
    public static readonly IReadOnlySet<string> KnownDirectives = new HashSet<string>(StringComparer.Ordinal)
    {
        "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src", "style-src-elem",
        "style-src-attr", "img-src", "font-src", "connect-src", "media-src", "object-src", "frame-src",
        "child-src", "worker-src", "manifest-src", "fenced-frame-src", "base-uri", "form-action",
        "frame-ancestors", "sandbox", "report-uri", "report-to", "upgrade-insecure-requests",
        "require-trusted-types-for", "trusted-types", "webrtc",
        // Deprecated or removed, but they exist; a browser that ignores them is no surprise.
        "block-all-mixed-content", "prefetch-src", "plugin-types", "navigate-to", "require-sri-for",
    };

    /// <summary>Directives a &lt;meta&gt; policy cannot carry; browsers ignore them there.</summary>
    public static readonly IReadOnlySet<string> NotInMeta = new HashSet<string>(StringComparer.Ordinal)
    {
        "frame-ancestors", "report-uri", "sandbox",
    };

    private static readonly HashSet<string> Keywords = new(StringComparer.Ordinal)
    {
        "self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic", "unsafe-hashes", "report-sample",
        "wasm-unsafe-eval", "unsafe-allow-redirects", "inline-speculation-rules", "trusted-types-eval",
        "report-sha256", "report-sha384", "report-sha512",
    };

    public string Text { get; }
    public bool ReportOnly { get; }
    public bool FromMeta { get; }
    /// <summary>Where the policy came from: "argument 1", "headers.txt:4", a URL.</summary>
    public string Origin { get; }
    public IReadOnlyList<Directive> Directives { get; }
    /// <summary>Names that appeared again after their first occurrence. Browsers ignore the repeats.</summary>
    public IReadOnlyList<string> Duplicates { get; }
    /// <summary>Directive names no browser knows. They are ignored.</summary>
    public IReadOnlyList<string> Unknown { get; }

    private Policy(string text, bool reportOnly, bool fromMeta, string origin, IReadOnlyList<Directive> directives,
        IReadOnlyList<string> duplicates, IReadOnlyList<string> unknown)
    {
        Text = text;
        ReportOnly = reportOnly;
        FromMeta = fromMeta;
        Origin = origin;
        Directives = directives;
        Duplicates = duplicates;
        Unknown = unknown;
    }

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9+.\-]*:$")]
    private static partial Regex SchemeSource();

    [GeneratedRegex(@"^[A-Za-z0-9\-]+$")]
    private static partial Regex DirectiveNameToken();

    [GeneratedRegex(@"[\t\n\f\r ]+")]
    private static partial Regex AsciiWhitespace();

    public static Policy Parse(string text, string origin, bool reportOnly = false, bool fromMeta = false)
    {
        ArgumentNullException.ThrowIfNull(text);
        var directives = new List<Directive>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var duplicates = new List<string>();
        var unknown = new List<string>();
        foreach (var piece in text.Split(';'))
        {
            var tokens = AsciiWhitespace().Split(piece.Trim()).Where(t => t.Length > 0).ToList();
            if (tokens.Count == 0)
            {
                continue;
            }
            var name = tokens[0].ToLowerInvariant();
            if (!DirectiveNameToken().IsMatch(name))
            {
                unknown.Add(tokens[0]);
                continue;
            }
            if (!seen.Add(name))
            {
                duplicates.Add(name);
                continue;
            }
            if (!KnownDirectives.Contains(name))
            {
                unknown.Add(name);
            }
            directives.Add(new Directive(name, tokens.Skip(1).Select(Classify).ToList()));
        }
        return new Policy(text, reportOnly, fromMeta, origin, directives, duplicates, unknown);
    }

    internal static Source Classify(string token)
    {
        if (token.Length >= 2 && token[0] == '\'' && token[^1] == '\'')
        {
            var inner = token[1..^1].ToLowerInvariant();
            if (Keywords.Contains(inner))
            {
                return new Source(token, SourceKind.Keyword);
            }
            if (inner.StartsWith("nonce-", StringComparison.Ordinal))
            {
                return new Source(token, SourceKind.Nonce);
            }
            if (inner.StartsWith("sha256-", StringComparison.Ordinal) || inner.StartsWith("sha384-", StringComparison.Ordinal)
                || inner.StartsWith("sha512-", StringComparison.Ordinal))
            {
                return new Source(token, SourceKind.Hash);
            }
            return new Source(token, SourceKind.Invalid);
        }
        var lower = token.ToLowerInvariant();
        if (token == "*")
        {
            return new Source(token, SourceKind.Wildcard);
        }
        if (Keywords.Contains(lower))
        {
            return new Source(token, SourceKind.UnquotedKeyword);
        }
        if (KnownDirectives.Contains(lower))
        {
            return new Source(token, SourceKind.DirectiveName);
        }
        if (SchemeSource().IsMatch(token))
        {
            return new Source(token, SourceKind.Scheme);
        }
        return new Source(token, SourceKind.Host);
    }

    public Directive? Get(string name) => Directives.FirstOrDefault(d => d.Name == name);

    /// <summary>The CSP Level 3 directive fallback list for a directive.</summary>
    public static IReadOnlyList<string> FallbackList(string directive) => directive switch
    {
        "script-src-elem" => ["script-src-elem", "script-src", "default-src"],
        "script-src-attr" => ["script-src-attr", "script-src", "default-src"],
        "style-src-elem" => ["style-src-elem", "style-src", "default-src"],
        "style-src-attr" => ["style-src-attr", "style-src", "default-src"],
        "worker-src" => ["worker-src", "child-src", "script-src", "default-src"],
        "frame-src" => ["frame-src", "child-src", "default-src"],
        "script-src" or "style-src" or "img-src" or "font-src" or "connect-src" or "media-src" or "object-src"
            or "child-src" or "manifest-src" or "fenced-frame-src" => [directive, "default-src"],
        _ => [directive],
    };

    /// <summary>The directive that governs <paramref name="directive"/> once fallbacks are applied, or null when none does.</summary>
    public Directive? Effective(string directive)
    {
        foreach (var name in FallbackList(directive))
        {
            var d = Get(name);
            if (d is not null)
            {
                return d;
            }
        }
        return null;
    }
}

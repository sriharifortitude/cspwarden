using System.Globalization;

namespace CspWarden;

public enum Severity
{
    Low,
    Medium,
    High,
}

/// <summary>One problem with one policy.</summary>
public sealed record Finding(string Rule, Severity Severity, string Origin, string? Directive, string Message);

/// <summary>A check and the text a person needs to understand and fix what it found.</summary>
public sealed record Rule(string Id, string Name, string Title, Severity Severity, string Why, string Fix,
    Func<Policy, IEnumerable<Finding>> Check);

public static class Rules
{
    /// <summary>CDNs that will serve any published package, including old AngularJS and other script gadgets.</summary>
    internal static readonly IReadOnlyList<string> OpenCdns =
        ["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com"];

    public static readonly IReadOnlyList<Rule> All =
    [
        // Reported by the input layer when a response, header file or page sets no policy at all.
        new("CSP000", "no-policy", "no Content-Security-Policy at all", Severity.High,
            "With no policy the browser applies no restriction: injected script runs, any page can frame this one, and nothing is reported.",
            "Start with: default-src 'self'; script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            _ => []),
        new("CSP001", "no-script-restriction", "nothing restricts scripts", Severity.High,
            "Without script-src or default-src the policy places no limit on where scripts load from or whether inline script runs, so it does nothing against cross-site scripting, which is what most policies are for.",
            "Add a script-src, ideally nonce-based: script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'.",
            NoScriptRestriction),
        new("CSP002", "unsafe-inline", "'unsafe-inline' allows inline script", Severity.High,
            "'unsafe-inline' lets any inline <script> and event-handler attribute run, which is exactly what an injected XSS payload is. Browsers ignore it when the same list has a nonce, a hash or 'strict-dynamic', so it is only safe as a fallback next to one of those.",
            "Replace it with nonces or hashes, and keep 'unsafe-inline' only as a fallback for browsers that predate them.",
            UnsafeInline),
        new("CSP003", "unsafe-eval", "'unsafe-eval' allows eval()", Severity.Medium,
            "'unsafe-eval' lets strings become code through eval(), new Function() and string arguments to setTimeout. An attacker who controls such a string runs script under the policy.",
            "Remove it and the eval() it supports; use 'wasm-unsafe-eval' if WebAssembly is the reason.",
            UnsafeEval),
        new("CSP004", "broad-script-source", "scripts allowed from any host or a whole scheme", Severity.High,
            "*, https:, http:, data: and blob: in the script list allow script from anywhere (or from content the attacker can create), so the allowlist restricts nothing. Browsers ignore these when 'strict-dynamic' is present.",
            "List the hosts that serve your scripts, or move to nonces with 'strict-dynamic'.",
            BroadScriptSource),
        new("CSP005", "open-cdn", "script allowlist includes a CDN that serves anyone's code", Severity.High,
            "Public CDNs such as cdnjs, jsDelivr, unpkg and ajax.googleapis.com serve any published package, including old AngularJS, whose templates execute expressions. Allowing the CDN allows those packages, which is a documented way around an allowlist policy.",
            "Pin the exact script with a hash or Subresource Integrity behind a nonce, or self-host it; or use 'strict-dynamic'.",
            OpenCdn),
        new("CSP006", "object-src", "plugins (object/embed) not disabled", Severity.Medium,
            "object-src governs <object> and <embed>. Without object-src 'none' (directly or through default-src 'none') plugin content can load from wherever the list allows and has been a way to run script around the policy.",
            "object-src 'none';",
            ObjectSrc),
        new("CSP007", "base-uri", "base-uri not set", Severity.Medium,
            "Without base-uri an injected <base href> changes where every relative URL on the page points, including the src of scripts that carry a valid nonce, so the attacker's server supplies them.",
            "base-uri 'none'; (or 'self' if the page uses <base>).",
            BaseUri),
        new("CSP008", "frame-ancestors", "frame-ancestors not set", Severity.Low,
            "frame-ancestors decides who may frame the page. Without it (or an X-Frame-Options header, which this tool cannot see) the page can be framed by any site for clickjacking.",
            "frame-ancestors 'none'; (or 'self'), sent as a header: it is ignored in a <meta> policy.",
            FrameAncestors),
        new("CSP009", "unquoted-keyword", "keyword written without quotes", Severity.Medium,
            "Keywords must be quoted. self without quotes is a host named \"self\", none is a host named \"none\". The policy then neither allows what was meant nor blocks what was meant, and browsers do not warn.",
            "Quote it: 'self', 'none', 'unsafe-inline'.",
            UnquotedKeyword),
        new("CSP010", "malformed", "directive that browsers ignore", Severity.Medium,
            "Browsers skip what they cannot read: an unknown directive name (a typo such as script_src), a repeated directive (only the first counts, common when two layers each add a header), a missing semicolon that turns the next directive into a source, and directives a <meta> policy cannot carry. Each silently removes a restriction someone wrote.",
            "Fix the name, merge the repeats into one directive, add the semicolon, or send the policy as a header.",
            Malformed),
        new("CSP011", "weak-nonce", "nonce too short to be unguessable", Severity.Medium,
            "A nonce only works if an attacker cannot predict it. CSP asks for at least 128 bits of randomness, freshly generated for each response. This rule checks the length; it cannot see whether a long value is regenerated each time.",
            "Generate 16 or more random bytes per response and base64-encode them.",
            WeakNonce),
        new("CSP012", "report-only", "policy is report-only", Severity.Low,
            "Content-Security-Policy-Report-Only reports violations and blocks nothing. That is right while rolling a policy out, and a gap if it is the only policy.",
            "Send the policy as Content-Security-Policy once the reports are clean.",
            ReportOnly),
        new("CSP013", "plaintext-source", "sources allowed over plain HTTP", Severity.Medium,
            "http: and http:// sources let content load without TLS, so anyone on the network path can replace it. For scripts that is code execution.",
            "Use https:// sources, and add upgrade-insecure-requests while migrating.",
            PlaintextSource),
        new("CSP014", "none-with-sources", "'none' listed with other sources", Severity.Low,
            "'none' only means none when it is alone. Listed with anything else it is ignored, so the directive allows the other sources, which is usually not what was meant.",
            "Use 'none' on its own, or remove it.",
            NoneWithSources),
    ];

    public static Rule? ById(string id) => All.FirstOrDefault(r => r.Id == id);

    public static IReadOnlyList<Finding> Run(Policy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return All.SelectMany(r => r.Check(policy)).ToList();
    }

    private static Finding F(string id, Severity severity, Policy p, string? directive, string message) =>
        new(id, severity, p.Origin, directive, message);

    private static bool HasNonceOrHash(Directive d) => d.Sources.Any(s => s.Kind is SourceKind.Nonce or SourceKind.Hash);

    private static bool HasStrictDynamic(Directive d) => d.Sources.Any(s => s.IsKeyword("strict-dynamic"));

    /// <summary>The script lists to judge: the one for script elements, and the one for attributes when it differs.</summary>
    private static IEnumerable<Directive> ScriptLists(Policy p)
    {
        var elem = p.Effective("script-src-elem");
        var attr = p.Effective("script-src-attr");
        if (elem is not null)
        {
            yield return elem;
        }
        if (attr is not null && !ReferenceEquals(attr, elem))
        {
            yield return attr;
        }
    }

    private static IEnumerable<Finding> NoScriptRestriction(Policy p)
    {
        if (p.Effective("script-src-elem") is null)
        {
            yield return F("CSP001", Severity.High, p, null, "neither script-src nor default-src is set, so scripts are not restricted at all");
        }
    }

    private static IEnumerable<Finding> UnsafeInline(Policy p)
    {
        foreach (var d in ScriptLists(p))
        {
            if (d.Sources.Any(s => s.IsKeyword("unsafe-inline")) && !HasNonceOrHash(d) && !HasStrictDynamic(d))
            {
                yield return F("CSP002", Severity.High, p, d.Name,
                    $"{d.Name} allows 'unsafe-inline' with no nonce, hash or 'strict-dynamic' to switch it off" + Via(p, d));
            }
        }
    }

    /// <summary>Explain a fallback: " (script-src falls back to default-src)".</summary>
    private static string Via(Policy p, Directive used) =>
        p.Get("script-src") is null && used.Name == "default-src" ? " (no script-src, so default-src applies)" : "";

    private static IEnumerable<Finding> UnsafeEval(Policy p)
    {
        var d = p.Effective("script-src-elem");
        if (d is not null && d.Sources.Any(s => s.IsKeyword("unsafe-eval")))
        {
            yield return F("CSP003", Severity.Medium, p, d.Name, $"{d.Name} allows 'unsafe-eval'" + Via(p, d));
        }
    }

    private static bool IsBroad(Source s) => s.Kind switch
    {
        SourceKind.Wildcard => true,
        SourceKind.Scheme => s.Text.ToLowerInvariant() is "http:" or "https:" or "data:" or "blob:" or "filesystem:",
        SourceKind.Host => s.Text.EndsWith("://*", StringComparison.Ordinal),
        _ => false,
    };

    private static IEnumerable<Finding> BroadScriptSource(Policy p)
    {
        var d = p.Effective("script-src-elem");
        if (d is null || HasStrictDynamic(d))
        {
            yield break;
        }
        var broad = d.Sources.Where(IsBroad).Select(s => s.Text).ToList();
        if (broad.Count > 0)
        {
            yield return F("CSP004", Severity.High, p, d.Name, $"{d.Name} allows script from {string.Join(", ", broad)}" + Via(p, d));
        }
    }

    internal static string HostOf(string source)
    {
        var s = source;
        var scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
        {
            s = s[(scheme + 3)..];
        }
        var cut = s.IndexOfAny(['/', ':']);
        return (cut >= 0 ? s[..cut] : s).ToLowerInvariant();
    }

    private static IEnumerable<Finding> OpenCdn(Policy p)
    {
        var d = p.Effective("script-src-elem");
        if (d is null || HasStrictDynamic(d))
        {
            yield break;
        }
        foreach (var s in d.Sources.Where(s => s.Kind == SourceKind.Host))
        {
            var host = HostOf(s.Text);
            var cdn = OpenCdns.FirstOrDefault(c => host == c || (host.StartsWith("*.", StringComparison.Ordinal) && c.EndsWith(host[1..], StringComparison.Ordinal)));
            if (cdn is not null)
            {
                yield return F("CSP005", Severity.High, p, d.Name, $"{d.Name} allows {s.Text}, which serves any published package");
            }
        }
    }

    private static IEnumerable<Finding> ObjectSrc(Policy p)
    {
        var d = p.Effective("object-src");
        if (d is null)
        {
            yield return F("CSP006", Severity.Medium, p, null, "neither object-src nor default-src is set, so plugin content is unrestricted");
        }
        else if (!(d.Sources.Count == 1 && d.Sources[0].IsKeyword("none")))
        {
            yield return F("CSP006", Severity.Medium, p, d.Name,
                d.Name == "object-src" ? "object-src is not 'none'" : $"no object-src, so default-src applies and it is not 'none'");
        }
    }

    private static IEnumerable<Finding> BaseUri(Policy p)
    {
        if (p.Get("base-uri") is not null)
        {
            yield break;
        }
        var script = p.Effective("script-src-elem");
        var nonceBased = script is not null && HasNonceOrHash(script);
        yield return F("CSP007", nonceBased ? Severity.Medium : Severity.Low, p, null,
            nonceBased ? "base-uri is not set, so an injected <base> can redirect nonced scripts with relative URLs"
                       : "base-uri is not set (it has no fallback to default-src)");
    }

    private static IEnumerable<Finding> FrameAncestors(Policy p)
    {
        if (p.Get("frame-ancestors") is null && !p.FromMeta)
        {
            yield return F("CSP008", Severity.Low, p, null, "frame-ancestors is not set (it has no fallback to default-src)");
        }
    }

    private static IEnumerable<Finding> UnquotedKeyword(Policy p)
    {
        foreach (var d in p.Directives)
        {
            foreach (var s in d.Sources.Where(s => s.Kind == SourceKind.UnquotedKeyword))
            {
                yield return F("CSP009", Severity.Medium, p, d.Name,
                    $"{d.Name} lists {s.Text} without quotes, which is a host named \"{s.Text}\", not '{s.Text.ToLowerInvariant()}'");
            }
        }
    }

    private static IEnumerable<Finding> Malformed(Policy p)
    {
        foreach (var u in p.Unknown)
        {
            yield return F("CSP010", Severity.Medium, p, u, $"\"{u}\" is not a directive browsers know, so it is ignored");
        }
        foreach (var dup in p.Duplicates.Distinct())
        {
            yield return F("CSP010", Severity.Medium, p, dup, $"{dup} appears more than once; browsers use the first and ignore the rest");
        }
        foreach (var d in p.Directives)
        {
            foreach (var s in d.Sources.Where(s => s.Kind == SourceKind.DirectiveName))
            {
                var nowhere = p.Get(s.Text.ToLowerInvariant()) is null ? $", so {s.Text} is never set" : "";
                yield return F("CSP010", Severity.High, p, d.Name, $"{d.Name} contains {s.Text}: a missing ';' makes it a source{nowhere}");
            }
            foreach (var s in d.Sources.Where(s => s.Kind == SourceKind.Invalid))
            {
                yield return F("CSP010", Severity.Low, p, d.Name, $"{d.Name} lists {s.Text}, which is not a keyword, nonce or hash and is ignored");
            }
            if (p.FromMeta && Policy.NotInMeta.Contains(d.Name))
            {
                yield return F("CSP010", Severity.Medium, p, d.Name, $"{d.Name} is ignored in a <meta> policy; send it as a header");
            }
        }
    }

    private static IEnumerable<Finding> WeakNonce(Policy p)
    {
        foreach (var d in p.Directives)
        {
            foreach (var s in d.Sources.Where(s => s.Kind == SourceKind.Nonce))
            {
                var value = s.Text[7..^1];
                var bits = NonceBits(value);
                if (bits is null)
                {
                    yield return F("CSP011", Severity.Medium, p, d.Name, $"nonce \"{value}\" has characters outside the base64 alphabet, which CSP does not allow in a nonce");
                }
                else if (bits < 128)
                {
                    yield return F("CSP011", Severity.Medium, p, d.Name,
                        string.Create(CultureInfo.InvariantCulture, $"nonce \"{value}\" carries at most {bits} bits; at least 128 (22 base64 characters) are needed"));
                }
            }
        }
    }

    /// <summary>
    /// The most randomness a nonce can carry: 6 bits per base64 or base64url character, not counting the
    /// trailing = padding. Null if it holds a character CSP's nonce grammar does not allow.
    /// </summary>
    internal static int? NonceBits(string value)
    {
        var body = value.TrimEnd('=');
        if (body.Length == 0 || !body.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '-' or '_'))
        {
            return null;
        }
        return body.Length * 6;
    }

    private static IEnumerable<Finding> ReportOnly(Policy p)
    {
        if (p.ReportOnly)
        {
            yield return F("CSP012", Severity.Low, p, null, "this policy is Report-Only: it reports violations and blocks nothing");
        }
    }

    private static IEnumerable<Finding> PlaintextSource(Policy p)
    {
        var script = p.Effective("script-src-elem");
        foreach (var d in p.Directives)
        {
            foreach (var s in d.Sources)
            {
                var lower = s.Text.ToLowerInvariant();
                var plaintext = (s.Kind == SourceKind.Scheme && lower == "http:") || (s.Kind == SourceKind.Host && lower.StartsWith("http://", StringComparison.Ordinal));
                // http: in the script list is CSP004's finding; do not report it twice.
                if (plaintext && !(ReferenceEquals(d, script) && lower == "http:" && !HasStrictDynamic(d)))
                {
                    yield return F("CSP013", Severity.Medium, p, d.Name, $"{d.Name} allows {s.Text} over plain HTTP");
                }
            }
        }
    }

    private static IEnumerable<Finding> NoneWithSources(Policy p)
    {
        foreach (var d in p.Directives)
        {
            // 'report-sample' and the report-sha keywords allow nothing, so they can sit beside 'none'.
            var allowing = d.Sources.Count(s => !s.IsKeyword("none") && !(s.Kind == SourceKind.Keyword && (s.Keyword == "report-sample" || s.Keyword.StartsWith("report-sha", StringComparison.Ordinal))));
            if (allowing > 0 && d.Sources.Any(s => s.IsKeyword("none")))
            {
                yield return F("CSP014", Severity.Low, p, d.Name, $"{d.Name} lists 'none' with other sources, so 'none' is ignored");
            }
        }
    }
}

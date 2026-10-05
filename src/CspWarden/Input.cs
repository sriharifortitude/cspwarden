using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace CspWarden;

/// <summary>Where policies come from: an argument, a file of response headers, an HTML file, or a live URL.</summary>
public static partial class Input
{
    public const long MaxFileBytes = 4 * 1024 * 1024;
    private const int MaxBodyBytes = 2 * 1024 * 1024;

    /// <summary>A header value may hold several policies separated by commas; each is enforced on its own.</summary>
    public static IEnumerable<string> SplitHeaderValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Split(',').Select(v => v.Trim()).Where(v => v.Length > 0);
    }

    /// <summary>Policies from response headers, as `curl -sI` prints them or a browser's devtools copy them.</summary>
    public static IReadOnlyList<Policy> FromHeaders(string text, string name)
    {
        ArgumentNullException.ThrowIfNull(text);
        var policies = new List<Policy>();
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
            {
                continue;
            }
            var header = line[..colon].Trim().ToLowerInvariant();
            var reportOnly = header == "content-security-policy-report-only";
            if (header != "content-security-policy" && !reportOnly)
            {
                continue;
            }
            var value = line[(colon + 1)..];
            // obs-fold: a continuation line starts with whitespace.
            while (i + 1 < lines.Length && lines[i + 1].Length > 0 && (lines[i + 1][0] == ' ' || lines[i + 1][0] == '\t'))
            {
                value += " " + lines[++i].Trim();
            }
            var origin = string.Create(CultureInfo.InvariantCulture, $"{name}:{i + 1}");
            policies.AddRange(SplitHeaderValue(value).Select(v => Policy.Parse(v, origin, reportOnly)));
        }
        return policies;
    }

    [GeneratedRegex(@"<meta\b[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex MetaTag();

    [GeneratedRegex(@"([a-zA-Z-]+)\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>]+))")]
    private static partial Regex Attribute();

    /// <summary>Policies from &lt;meta http-equiv="Content-Security-Policy"&gt; elements.</summary>
    public static IReadOnlyList<Policy> FromHtml(string html, string name)
    {
        ArgumentNullException.ThrowIfNull(html);
        var policies = new List<Policy>();
        foreach (Match tag in MetaTag().Matches(html))
        {
            var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match a in Attribute().Matches(tag.Value))
            {
                var value = a.Groups[2].Success ? a.Groups[2].Value : a.Groups[3].Success ? a.Groups[3].Value : a.Groups[4].Value;
                attrs.TryAdd(a.Groups[1].Value, WebUtility.HtmlDecode(value));
            }
            if (attrs.TryGetValue("http-equiv", out var equiv) && equiv.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase)
                && attrs.TryGetValue("content", out var content))
            {
                var line = html[..tag.Index].Count(c => c == '\n') + 1;
                var origin = string.Create(CultureInfo.InvariantCulture, $"{name}:{line} <meta>");
                // A meta element holds one policy; commas are not separators there, but nothing valid contains one.
                policies.Add(Policy.Parse(content, origin, reportOnly: false, fromMeta: true));
            }
        }
        return policies;
    }

    public static string ReadFile(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new InputException($"{path}: no such file");
        }
        if (info.Length > MaxFileBytes)
        {
            throw new InputException($"{path}: larger than {MaxFileBytes >> 20} MiB; refusing it");
        }
        try
        {
            var bytes = File.ReadAllBytes(path);
            return new UTF8Encoding(false, true).GetString(bytes).TrimStart('﻿');
        }
        catch (DecoderFallbackException)
        {
            throw new InputException($"{path}: not valid UTF-8");
        }
        catch (IOException e)
        {
            throw new InputException($"{path}: cannot read ({e.GetType().Name})");
        }
    }

    /// <summary>Fetch a URL and read its policies: response headers, then any &lt;meta&gt; in an HTML body.</summary>
    public static async Task<(IReadOnlyList<Policy> Policies, Uri FinalUrl)> FromUrlAsync(Uri url, HttpMessageHandler? handler = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps)
        {
            throw new InputException($"{url}: only http and https URLs can be fetched");
        }
        using var client = handler is null
            ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5 }, disposeHandler: true)
            : new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(15);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("cspwarden/0.1");
        HttpResponseMessage response;
        try
        {
            response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            throw new InputException($"{url}: {e.Message}");
        }
        using (response)
        {
            var final = response.RequestMessage?.RequestUri ?? url;
            var origin = final.ToString();
            var policies = new List<Policy>();
            foreach (var (name, reportOnly) in new[] { ("Content-Security-Policy", false), ("Content-Security-Policy-Report-Only", true) })
            {
                if (response.Headers.TryGetValues(name, out var values))
                {
                    foreach (var v in values)
                    {
                        policies.AddRange(SplitHeaderValue(v).Select(p => Policy.Parse(p, origin, reportOnly)));
                    }
                }
            }
            var type = response.Content.Headers.ContentType?.MediaType;
            if (type is "text/html" or "application/xhtml+xml")
            {
                var body = await ReadCappedAsync(response.Content).ConfigureAwait(false);
                policies.AddRange(FromHtml(body, origin));
            }
            return (policies, final);
        }
    }

    private static async Task<string> ReadCappedAsync(HttpContent content)
    {
        await using var stream = await content.ReadAsStreamAsync().ConfigureAwait(false);
        var buffer = new byte[MaxBodyBytes];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(total)).ConfigureAwait(false)) > 0)
        {
            total += read;
        }
        return Encoding.UTF8.GetString(buffer, 0, total);
    }
}

/// <summary>An input that could not be read. It is reported, and the run exits 2.</summary>
public sealed class InputException : Exception
{
    public InputException()
    {
    }

    public InputException(string message) : base(message)
    {
    }

    public InputException(string message, Exception inner) : base(message, inner)
    {
    }
}

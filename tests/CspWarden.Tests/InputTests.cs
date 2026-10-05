using System.Net;
using System.Text;

namespace CspWarden.Tests;

public class InputTests
{
    [Fact]
    public void A_header_value_may_hold_several_policies_separated_by_commas()
    {
        Assert.Equal(["default-src 'self'", "script-src 'none'"], Input.SplitHeaderValue("default-src 'self', script-src 'none' ,,"));
    }

    [Fact]
    public void Headers_are_read_case_insensitively_with_line_numbers_and_report_only()
    {
        const string text = "HTTP/2 200\r\nContent-Type: text/html\r\nCONTENT-SECURITY-POLICY: default-src 'self'\r\nContent-Security-Policy-Report-Only: img-src *\r\nX-Other: y\r\n";
        var policies = Input.FromHeaders(text, "h.txt");
        Assert.Equal(2, policies.Count);
        Assert.Equal("h.txt:3", policies[0].Origin);
        Assert.False(policies[0].ReportOnly);
        Assert.True(policies[1].ReportOnly);
        Assert.Equal("h.txt:4", policies[1].Origin);
    }

    [Fact]
    public void A_folded_header_continuation_line_is_joined()
    {
        var policies = Input.FromHeaders("Content-Security-Policy: default-src 'self';\n  script-src 'none'\nServer: x\n", "h");
        Assert.Single(policies);
        Assert.Equal(["default-src", "script-src"], policies[0].Directives.Select(d => d.Name));
    }

    [Fact]
    public void Headers_that_are_not_csp_are_ignored_even_if_they_mention_it()
    {
        Assert.Empty(Input.FromHeaders("X-Note: Content-Security-Policy: default-src *\nlink: <a>; rel=preload\n", "h"));
    }

    [Fact]
    public void Meta_tags_are_read_with_either_quote_style_and_html_entities()
    {
        const string html = "<html><head>\n<META HTTP-EQUIV='Content-Security-Policy' content=\"script-src &#39;self&#39; https://a.example\">\n<meta name=viewport content=width=device-width>\n</head></html>";
        var policies = Input.FromHtml(html, "p.html");
        var p = Assert.Single(policies);
        Assert.True(p.FromMeta);
        Assert.Equal("p.html:2 <meta>", p.Origin);
        Assert.Equal(["'self'", "https://a.example"], p.Get("script-src")!.Sources.Select(s => s.Text));
    }

    [Fact]
    public void A_meta_tag_for_something_else_is_ignored()
    {
        Assert.Empty(Input.FromHtml("<meta http-equiv=\"refresh\" content=\"5\"><meta name=\"description\" content=\"Content-Security-Policy\">", "p"));
    }

    [Fact]
    public void A_missing_oversized_or_binary_file_is_an_input_error()
    {
        var dir = Directory.CreateTempSubdirectory("cspwarden-");
        try
        {
            Assert.Contains("no such file", Assert.Throws<InputException>(() => Input.ReadFile(Path.Combine(dir.FullName, "nope"))).Message);
            var big = Path.Combine(dir.FullName, "big");
            using (var f = File.Create(big))
            {
                f.SetLength(Input.MaxFileBytes + 1);
            }
            Assert.Contains("larger than 4 MiB", Assert.Throws<InputException>(() => Input.ReadFile(big)).Message);
            var bin = Path.Combine(dir.FullName, "bin");
            File.WriteAllBytes(bin, [0x41, 0xFF, 0xFE]);
            Assert.Contains("not valid UTF-8", Assert.Throws<InputException>(() => Input.ReadFile(bin)).Message);
            var bom = Path.Combine(dir.FullName, "bom");
            File.WriteAllBytes(bom, [0xEF, 0xBB, 0xBF, 0x61]);
            Assert.Equal("a", Input.ReadFile(bom));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = respond(request);
            response.RequestMessage = request;
            return Task.FromResult(response);
        }
    }

    private static HttpResponseMessage Html(string body, params (string Name, string Value)[] headers)
    {
        var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "text/html") };
        foreach (var (name, value) in headers)
        {
            r.Headers.TryAddWithoutValidation(name, value);
        }
        return r;
    }

    [Fact]
    public async Task A_url_yields_its_header_policies_and_its_meta_policy()
    {
        using var handler = new FakeHandler(_ => Html(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"img-src 'self'\">",
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy-Report-Only", "script-src 'none'")));
        var (policies, final) = await Input.FromUrlAsync(new Uri("https://example.com/"), handler);
        Assert.Equal(3, policies.Count);
        Assert.Equal(1, policies.Count(p => p.ReportOnly));
        Assert.Equal(1, policies.Count(p => p.FromMeta));
        Assert.Equal("https://example.com/", final.ToString());
    }

    [Fact]
    public async Task A_non_html_body_is_not_searched_for_meta_tags()
    {
        using var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<meta http-equiv=\"Content-Security-Policy\" content=\"img-src *\">", Encoding.UTF8, "application/json"),
        });
        var (policies, _) = await Input.FromUrlAsync(new Uri("https://example.com/api"), handler);
        Assert.Empty(policies);
    }

    [Fact]
    public async Task Only_http_and_https_urls_are_fetched_and_network_failures_are_input_errors()
    {
        await Assert.ThrowsAsync<InputException>(() => Input.FromUrlAsync(new Uri("file:///etc/passwd")));
        await Assert.ThrowsAsync<InputException>(() => Input.FromUrlAsync(new Uri("ftp://example.com/")));
        using var failing = new FakeHandler(_ => throw new HttpRequestException("connection refused"));
        var e = await Assert.ThrowsAsync<InputException>(() => Input.FromUrlAsync(new Uri("https://example.com/"), failing));
        Assert.Contains("connection refused", e.Message);
    }
}

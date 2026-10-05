using System.Net;
using System.Text;
using System.Text.Json;

namespace CspWarden.Tests;

public class CliTests
{
    private static readonly string Root = FindRoot();

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CspWarden.slnx")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new InvalidOperationException("repository root not found");
    }

    private static string Fixture(string name) => Path.Combine(Root, "testdata", name);

    private sealed record Out(int Code, string Stdout, string Stderr);

    private static async Task<Out> Run(params string[] args)
    {
        using var o = new StringWriter();
        using var e = new StringWriter();
        var code = await Program.RunAsync(args, o, e);
        return new Out(code, o.ToString().Replace("\r\n", "\n", StringComparison.Ordinal), e.ToString().Replace("\r\n", "\n", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_fixtures_are_reported_with_their_origins()
    {
        var r = await Run("check", "--brief", "--headers", Fixture("headers.txt"), "--html", Fixture("page.html"));
        Assert.Equal(1, r.Code);
        foreach (var expected in new[]
        {
            "headers.txt:4\n",
            "headers.txt:5 (report-only)\n",
            "page.html:5 <meta>\n",
            "HIGH    CSP002  script-src allows 'unsafe-inline'",
            "HIGH    CSP010  script-src contains object-src: a missing ';'",
            "MEDIUM  CSP010  frame-ancestors is ignored in a <meta> policy",
            "18 finding(s): 3 high, 10 medium, 5 low, in 3 policies",
        })
        {
            Assert.Contains(expected, r.Stdout, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_policy_argument_is_checked_and_a_good_one_passes_at_the_strictest_level()
    {
        var bad = await Run("check", "default-src 'self' 'unsafe-inline'");
        Assert.Equal(1, bad.Code);
        var good = await Run("check", "--fail-on", "low", "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        Assert.Equal(0, good.Code);
        Assert.Contains("0 finding(s): none, in 1 policy", good.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_sets_the_exit_code()
    {
        var policy = "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA' 'strict-dynamic'; object-src 'none'; frame-ancestors 'none'"; // only CSP007 (medium)
        Assert.Equal(1, (await Run("check", "--fail-on", "low", policy)).Code);
        Assert.Equal(1, (await Run("check", "--fail-on", "medium", policy)).Code);
        Assert.Equal(0, (await Run("check", "--fail-on", "high", policy)).Code);
        Assert.Equal(0, (await Run("check", "--fail-on=none", "img-src *")).Code);
    }

    [Fact]
    public async Task Brief_drops_the_policy_text_and_fixes()
    {
        var full = (await Run("check", "img-src *")).Stdout;
        var brief = (await Run("check", "--brief", "img-src *")).Stdout;
        Assert.Contains("fix: ", full, StringComparison.Ordinal);
        Assert.DoesNotContain("fix:", brief, StringComparison.Ordinal);
        Assert.DoesNotContain("img-src *\n", brief, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Json_is_complete_and_has_empty_lists_not_nulls()
    {
        var doc = JsonDocument.Parse((await Run("check", "--format", "json", "--headers", Fixture("headers.txt"))).Stdout).RootElement;
        Assert.Equal(2, doc.GetProperty("policies").GetArrayLength());
        Assert.True(doc.GetProperty("policies")[1].GetProperty("reportOnly").GetBoolean());
        var first = doc.GetProperty("findings")[0];
        foreach (var key in new[] { "rule", "name", "severity", "origin", "message", "fix" })
        {
            Assert.True(first.TryGetProperty(key, out _), key);
        }
        Assert.Equal(0, doc.GetProperty("errors").GetArrayLength());
    }

    [Fact]
    public async Task Output_is_deterministic()
    {
        var a = await Run("check", "--headers", Fixture("headers.txt"), "--html", Fixture("page.html"));
        var b = await Run("check", "--headers", Fixture("headers.txt"), "--html", Fixture("page.html"));
        Assert.Equal(a.Stdout, b.Stdout);
    }

    [Fact]
    public async Task A_page_that_sets_no_policy_is_a_finding_not_a_pass()
    {
        var dir = Directory.CreateTempSubdirectory("cspwarden-");
        try
        {
            var headers = Path.Combine(dir.FullName, "h.txt");
            File.WriteAllText(headers, "HTTP/1.1 200 OK\nServer: x\n");
            var r = await Run("check", "--headers", headers);
            Assert.Equal(1, r.Code);
            Assert.Contains("CSP000  no Content-Security-Policy is set", r.Stdout, StringComparison.Ordinal);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task An_unreadable_input_is_named_and_fails_the_run_but_the_rest_is_still_checked()
    {
        var r = await Run("check", "img-src *", "--headers", Path.Combine(Root, "testdata", "does-not-exist.txt"));
        Assert.Equal(2, r.Code);
        Assert.Contains("does-not-exist.txt: no such file", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("1 input(s) could not be read", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("CSP001", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_rules_command_explains_every_rule()
    {
        var r = await Run("rules");
        Assert.Equal(0, r.Code);
        Assert.Equal(15, r.Stdout.Split("    why: ").Length - 1);
        Assert.Equal(15, r.Stdout.Split("    fix: ").Length - 1);
        Assert.Contains("CSP011", r.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData]
    [InlineData("nope")]
    [InlineData("check")]
    [InlineData("check", "--format", "xml", "x")]
    [InlineData("check", "--fail-on", "urgent", "x")]
    [InlineData("check", "--bogus", "x")]
    [InlineData("check", "--url")]
    [InlineData("rules", "extra")]
    public async Task Usage_errors_exit_2_with_the_usage_text(params string[] args)
    {
        var r = await Run(args);
        Assert.Equal(2, r.Code);
        Assert.Contains("usage: cspwarden", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_url_is_fetched_through_the_handler_and_checked()
    {
        using var handler = new FakeHandler();
        using var o = new StringWriter();
        using var e = new StringWriter();
        var code = await Program.RunAsync(["check", "--brief", "--url", "https://example.com/"], o, e, handler);
        Assert.Equal(1, code);
        Assert.Contains("https://example.com/\n", o.ToString().Replace("\r\n", "\n", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Contains("CSP002", o.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_relative_url_is_a_clear_error()
    {
        var r = await Run("check", "--url", "example.com/page");
        Assert.Equal(2, r.Code);
        Assert.Contains("not an absolute URL", r.Stderr, StringComparison.Ordinal);
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("<html></html>", Encoding.UTF8, "text/html"),
                RequestMessage = request,
            };
            response.Headers.TryAddWithoutValidation("Content-Security-Policy", "script-src 'self' 'unsafe-inline'");
            return Task.FromResult(response);
        }
    }
}

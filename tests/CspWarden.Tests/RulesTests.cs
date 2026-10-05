namespace CspWarden.Tests;

public class RulesTests
{
    private static List<string> Ids(string policy, bool reportOnly = false, bool meta = false) =>
        Rules.Run(Policy.Parse(policy, "test", reportOnly, meta)).Select(f => f.Rule).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();

    private static List<Finding> Only(string rule, string policy, bool meta = false) =>
        Rules.Run(Policy.Parse(policy, "test", fromMeta: meta)).Where(f => f.Rule == rule).ToList();

    // A policy that is clean except for what each test adds.
    private const string Good = "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

    [Fact]
    public void A_nonce_and_strict_dynamic_policy_passes_everything()
    {
        Assert.Empty(Ids(Good));
    }

    // ---- CSP001 -------------------------------------------------------------

    [Fact]
    public void Scripts_are_unrestricted_without_script_src_or_default_src()
    {
        Assert.Single(Only("CSP001", "img-src 'self'"));
        Assert.Empty(Only("CSP001", "default-src 'self'"));
        Assert.Empty(Only("CSP001", "script-src 'self'"));
        Assert.Empty(Only("CSP001", "script-src-elem 'self'"));
        Assert.Single(Only("CSP001", "script-src-attr 'none'; img-src a"));
    }

    // ---- CSP002 -------------------------------------------------------------

    [Theory]
    [InlineData("script-src 'self' 'unsafe-inline'", 1)]
    [InlineData("default-src 'self' 'unsafe-inline'", 1)]
    [InlineData("script-src 'unsafe-inline' 'nonce-abc'", 0)]
    [InlineData("script-src 'unsafe-inline' 'sha256-abc='", 0)]
    [InlineData("script-src 'unsafe-inline' 'strict-dynamic'", 0)]
    [InlineData("script-src 'self'", 0)]
    [InlineData("script-src 'unsafe-inline'; script-src-elem 'nonce-abc'", 1)]
    [InlineData("style-src 'unsafe-inline'; script-src 'self'", 0)]
    [InlineData("script-src-elem 'nonce-abc'; script-src-attr 'unsafe-inline'", 1)]
    public void Unsafe_inline_matters_only_when_nothing_switches_it_off(string policy, int expected) =>
        Assert.Equal(expected, Only("CSP002", policy).Count);

    [Fact]
    public void Unsafe_inline_via_default_src_says_so()
    {
        Assert.Contains("default-src applies", Only("CSP002", "default-src 'unsafe-inline'")[0].Message);
    }

    [Fact]
    public void A_nonce_in_script_src_does_not_save_an_unsafe_inline_in_a_different_directive()
    {
        Assert.Empty(Only("CSP002", "default-src 'unsafe-inline'; script-src 'nonce-abc'"));
    }

    // ---- CSP003 -------------------------------------------------------------

    [Fact]
    public void Unsafe_eval_is_reported_where_it_applies()
    {
        Assert.Single(Only("CSP003", "script-src 'self' 'unsafe-eval'"));
        Assert.Single(Only("CSP003", "default-src 'unsafe-eval'"));
        Assert.Empty(Only("CSP003", "script-src 'self' 'wasm-unsafe-eval'"));
        Assert.Empty(Only("CSP003", "img-src 'unsafe-eval'; script-src 'self'"));
    }

    // ---- CSP004 / CSP005 -----------------------------------------------------

    [Theory]
    [InlineData("script-src *", 1)]
    [InlineData("script-src https:", 1)]
    [InlineData("script-src http: https:", 1)]
    [InlineData("script-src data:", 1)]
    [InlineData("script-src blob:", 1)]
    [InlineData("script-src https://*", 1)]
    [InlineData("script-src 'self' https://a.example.com", 0)]
    [InlineData("script-src https: 'nonce-abc' 'strict-dynamic'", 0)]
    [InlineData("script-src *.example.com", 0)]
    [InlineData("img-src *; script-src 'self'", 0)]
    public void Broad_script_sources_are_ignored_by_strict_dynamic_and_not_otherwise(string policy, int expected) =>
        Assert.Equal(expected, Only("CSP004", policy).Count);

    [Theory]
    [InlineData("script-src https://cdn.jsdelivr.net", 1)]
    [InlineData("script-src cdnjs.cloudflare.com", 1)]
    [InlineData("script-src https://unpkg.com/lib/", 1)]
    [InlineData("script-src https://ajax.googleapis.com:443", 1)]
    [InlineData("script-src https://cdn.jsdelivr.net 'strict-dynamic' 'nonce-abc'", 0)]
    [InlineData("script-src https://cdn.example.com", 0)]
    [InlineData("img-src https://cdn.jsdelivr.net; script-src 'self'", 0)]
    [InlineData("script-src https://notcdn.jsdelivr.net.evil.example", 0)]
    public void Open_cdns_in_the_script_list_are_reported(string policy, int expected) =>
        Assert.Equal(expected, Only("CSP005", policy).Count);

    // ---- CSP006 / CSP007 / CSP008 --------------------------------------------

    [Fact]
    public void Object_src_must_end_up_none()
    {
        Assert.Single(Only("CSP006", "script-src 'self'"));
        Assert.Empty(Only("CSP006", "script-src 'self'; object-src 'none'"));
        Assert.Empty(Only("CSP006", "default-src 'none'"));
        Assert.Single(Only("CSP006", "default-src 'self'"));
        Assert.Single(Only("CSP006", "object-src 'self'"));
        Assert.Single(Only("CSP006", "object-src 'none' https://a"));
        Assert.Empty(Only("CSP006", "default-src 'self'; object-src 'none'"));
    }

    [Fact]
    public void Base_uri_has_no_fallback_and_matters_more_with_nonces()
    {
        Assert.Empty(Only("CSP007", "base-uri 'none'"));
        Assert.Empty(Only("CSP007", "default-src 'self'; base-uri 'self'"));
        Assert.Equal(Severity.Low, Only("CSP007", "default-src 'self'")[0].Severity);
        Assert.Equal(Severity.Medium, Only("CSP007", "script-src 'nonce-abc'")[0].Severity);
        Assert.Equal(Severity.Medium, Only("CSP007", "script-src 'sha256-abc='")[0].Severity);
    }

    [Fact]
    public void Frame_ancestors_is_not_expected_in_a_meta_policy()
    {
        Assert.Single(Only("CSP008", "default-src 'self'"));
        Assert.Empty(Only("CSP008", "frame-ancestors 'none'"));
        Assert.Empty(Only("CSP008", "default-src 'self'", meta: true));
    }

    // ---- CSP009 -------------------------------------------------------------

    [Fact]
    public void Unquoted_keywords_are_reported_with_the_host_they_actually_mean()
    {
        var f = Only("CSP009", "script-src self unsafe-inline 'none'");
        Assert.Equal(2, f.Count);
        Assert.Contains("a host named \"self\"", f[0].Message);
        Assert.Empty(Only("CSP009", "script-src 'self' example.com"));
    }

    // ---- CSP010 -------------------------------------------------------------

    [Fact]
    public void Browsers_silently_skip_these()
    {
        Assert.Contains("\"script_src\" is not a directive", Only("CSP010", "script_src 'none'")[0].Message);
        Assert.Contains("appears more than once", Only("CSP010", "img-src a; img-src b")[0].Message);
        var missing = Only("CSP010", "script-src 'self' object-src 'none'");
        Assert.Single(missing);
        Assert.Equal(Severity.High, missing[0].Severity);
        Assert.Contains("a missing ';'", missing[0].Message);
        Assert.Contains("object-src is never set", missing[0].Message);
        Assert.Contains("not a keyword, nonce or hash", Only("CSP010", "script-src 'selff'")[0].Message);
    }

    [Fact]
    public void A_meta_policy_cannot_carry_frame_ancestors_report_uri_or_sandbox()
    {
        Assert.Equal(3, Only("CSP010", "frame-ancestors 'none'; report-uri /r; sandbox", meta: true).Count);
        Assert.Empty(Only("CSP010", "frame-ancestors 'none'; report-uri /r; sandbox"));
    }

    [Fact]
    public void A_missing_semicolon_that_swallows_a_directive_already_set_elsewhere_says_so_differently()
    {
        var f = Only("CSP010", "script-src 'self' img-src a; img-src b");
        Assert.DoesNotContain("never set", f[0].Message);
    }

    // ---- CSP011 -------------------------------------------------------------

    [Theory]
    [InlineData("'nonce-AAAAAAAAAAAAAAAAAAAAAA'", 0)] // 22 chars = 132 bits
    [InlineData("'nonce-AAAAAAAAAAAAAAAAAAAAAA=='", 0)]
    [InlineData("'nonce-abcdefghijklmnopqrstuvwx'", 0)]
    [InlineData("'nonce-AAAAAAAAAAAAAAAAAAAAA'", 1)] // 21 chars = 126 bits
    [InlineData("'nonce-r4nd0m'", 1)]
    [InlineData("'nonce-abc'", 1)]
    [InlineData("'nonce-'", 1)]
    [InlineData("'nonce-AAAA_AAAA-AAAA+AAAA/AAAA'", 0)]
    [InlineData("'nonce-not!valid!chars!!!!!!!!!!'", 1)]
    public void A_nonce_needs_128_bits_of_base64(string nonce, int expected) =>
        Assert.Equal(expected, Only("CSP011", $"script-src {nonce}").Count);

    [Fact]
    public void Nonce_bits_count_six_per_character_without_padding()
    {
        Assert.Equal(132, Rules.NonceBits("AAAAAAAAAAAAAAAAAAAAAA"));
        Assert.Equal(132, Rules.NonceBits("AAAAAAAAAAAAAAAAAAAAAA=="));
        Assert.Null(Rules.NonceBits("a b"));
        Assert.Null(Rules.NonceBits("=="));
    }

    // ---- CSP012 / CSP013 / CSP014 --------------------------------------------

    [Fact]
    public void Report_only_policies_are_flagged()
    {
        Assert.Contains("CSP012", Ids(Good, reportOnly: true));
        Assert.DoesNotContain("CSP012", Ids(Good));
    }

    [Theory]
    [InlineData("img-src http:", 1)]
    [InlineData("img-src http://images.example.com", 1)]
    [InlineData("img-src https://images.example.com", 0)]
    [InlineData("img-src HTTP://IMAGES.EXAMPLE.COM", 1)]
    [InlineData("script-src 'self' http://legacy.example.com", 1)]
    public void Plain_http_sources_are_reported(string policy, int expected) =>
        Assert.Equal(expected, Only("CSP013", policy).Count);

    [Fact]
    public void Http_scheme_in_the_script_list_is_reported_once_as_broad_not_twice()
    {
        Assert.Single(Only("CSP004", "script-src http:"));
        Assert.Empty(Only("CSP013", "script-src http:"));
        Assert.Single(Only("CSP013", "script-src http: 'nonce-abc' 'strict-dynamic'"));
    }

    [Fact]
    public void None_is_ignored_when_it_has_company()
    {
        Assert.Single(Only("CSP014", "script-src 'none' 'self'"));
        Assert.Empty(Only("CSP014", "script-src 'none'"));
        // Found on a live site's policy: report-sample allows nothing, so 'none' still means none.
        Assert.Empty(Only("CSP014", "script-src-attr 'none' 'report-sample'"));
        Assert.Empty(Only("CSP014", "script-src 'none' 'report-sha256'"));
        Assert.Single(Only("CSP014", "script-src 'none' 'report-sample' https://a.example"));
    }

    // ---- structure ----------------------------------------------------------

    [Fact]
    public void Every_rule_is_documented_and_ids_are_ordered_and_unique()
    {
        var previous = "";
        foreach (var r in Rules.All)
        {
            Assert.True(string.CompareOrdinal(r.Id, previous) > 0, $"{r.Id} out of order");
            previous = r.Id;
            Assert.False(string.IsNullOrWhiteSpace(r.Name + r.Title + r.Why + r.Fix), r.Id);
        }
        Assert.Equal(15, Rules.All.Count);
        Assert.Equal("CSP000", Rules.All[0].Id);
    }

    [Fact]
    public void Host_extraction_drops_scheme_port_and_path()
    {
        Assert.Equal("cdn.jsdelivr.net", Rules.HostOf("https://CDN.jsdelivr.net:443/npm/x"));
        Assert.Equal("unpkg.com", Rules.HostOf("unpkg.com/lib"));
    }
}

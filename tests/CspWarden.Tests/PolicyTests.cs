namespace CspWarden.Tests;

public class PolicyTests
{
    private static Policy P(string text, bool meta = false) => Policy.Parse(text, "test", fromMeta: meta);

    private static string[] Texts(Directive d) => d.Sources.Select(s => s.Text).ToArray();

    [Fact]
    public void Directives_are_split_on_semicolons_and_names_are_lowercased()
    {
        var p = P("Default-SRC 'self'; script-src  'nonce-abc'   https://a.example ;;  img-src data:");
        Assert.Equal(["default-src", "script-src", "img-src"], p.Directives.Select(d => d.Name));
        Assert.Equal(["'nonce-abc'", "https://a.example"], Texts(p.Get("script-src")!));
    }

    [Fact]
    public void A_repeated_directive_keeps_the_first_and_is_reported()
    {
        var p = P("script-src 'self'; script-src 'unsafe-inline'; img-src a; IMG-SRC b");
        Assert.Equal(["'self'"], Texts(p.Get("script-src")!));
        Assert.Equal(["script-src", "img-src"], p.Duplicates);
    }

    [Fact]
    public void Unknown_directive_names_are_reported_and_still_kept()
    {
        var p = P("script_src 'none'; frame-ancestors 'none'; made-up x");
        Assert.Contains("script_src", p.Unknown);
        Assert.Contains("made-up", p.Unknown);
        Assert.DoesNotContain("frame-ancestors", p.Unknown);
    }

    [Theory]
    [InlineData("'self'", SourceKind.Keyword)]
    [InlineData("'SELF'", SourceKind.Keyword)]
    [InlineData("'none'", SourceKind.Keyword)]
    [InlineData("'unsafe-inline'", SourceKind.Keyword)]
    [InlineData("'strict-dynamic'", SourceKind.Keyword)]
    [InlineData("'nonce-AbC123=='", SourceKind.Nonce)]
    [InlineData("'sha256-abc='", SourceKind.Hash)]
    [InlineData("'sha384-abc='", SourceKind.Hash)]
    [InlineData("'sha512-abc='", SourceKind.Hash)]
    [InlineData("https:", SourceKind.Scheme)]
    [InlineData("data:", SourceKind.Scheme)]
    [InlineData("*", SourceKind.Wildcard)]
    [InlineData("self", SourceKind.UnquotedKeyword)]
    [InlineData("none", SourceKind.UnquotedKeyword)]
    [InlineData("unsafe-inline", SourceKind.UnquotedKeyword)]
    [InlineData("object-src", SourceKind.DirectiveName)]
    [InlineData("example.com", SourceKind.Host)]
    [InlineData("*.example.com", SourceKind.Host)]
    [InlineData("https://example.com:8443/path/", SourceKind.Host)]
    [InlineData("'sha1-abc='", SourceKind.Invalid)]
    [InlineData("'nonsense'", SourceKind.Invalid)]
    public void Tokens_are_classified_the_way_a_browser_reads_them(string token, SourceKind expected) =>
        Assert.Equal(expected, Policy.Classify(token).Kind);

    [Fact]
    public void Whitespace_other_than_spaces_separates_tokens()
    {
        var p = P("script-src\t'self'\r\n 'nonce-x'");
        Assert.Equal(["'self'", "'nonce-x'"], Texts(p.Get("script-src")!));
    }

    [Theory]
    [InlineData("script-src-elem", new[] { "script-src-elem", "script-src", "default-src" })]
    [InlineData("script-src-attr", new[] { "script-src-attr", "script-src", "default-src" })]
    [InlineData("style-src-elem", new[] { "style-src-elem", "style-src", "default-src" })]
    [InlineData("worker-src", new[] { "worker-src", "child-src", "script-src", "default-src" })]
    [InlineData("frame-src", new[] { "frame-src", "child-src", "default-src" })]
    [InlineData("img-src", new[] { "img-src", "default-src" })]
    [InlineData("object-src", new[] { "object-src", "default-src" })]
    [InlineData("base-uri", new[] { "base-uri" })]
    [InlineData("frame-ancestors", new[] { "frame-ancestors" })]
    [InlineData("form-action", new[] { "form-action" })]
    public void Fallback_lists_follow_the_spec(string directive, string[] expected) =>
        Assert.Equal(expected, Policy.FallbackList(directive));

    [Fact]
    public void Effective_picks_the_first_directive_in_the_fallback_list_that_is_set()
    {
        var p = P("default-src 'none'; script-src 'self'; script-src-attr 'unsafe-inline'");
        Assert.Equal("script-src", p.Effective("script-src-elem")!.Name);
        Assert.Equal("script-src-attr", p.Effective("script-src-attr")!.Name);
        Assert.Equal("default-src", p.Effective("img-src")!.Name);
        Assert.Null(P("img-src a").Effective("script-src-elem"));
        Assert.Null(P("default-src a").Effective("base-uri"));
    }

    [Fact]
    public void Keyword_comparison_ignores_quotes_and_case()
    {
        Assert.True(Policy.Classify("'Unsafe-Inline'").IsKeyword("unsafe-inline"));
        Assert.False(Policy.Classify("unsafe-inline").IsKeyword("unsafe-inline"));
    }

    [Fact]
    public void An_empty_policy_has_no_directives()
    {
        Assert.Empty(P("").Directives);
        Assert.Empty(P(" ;  ; ").Directives);
    }

    [Fact]
    public void A_directive_name_must_look_like_one()
    {
        var p = P("'self'; http://x");
        Assert.Empty(p.Directives);
        Assert.Equal(2, p.Unknown.Count);
    }
}

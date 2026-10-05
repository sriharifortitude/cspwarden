using System.Globalization;
using System.Text;

namespace CspWarden;

public static class Program
{
    public const string Usage = """
        usage: cspwarden check [POLICY...] [--headers FILE]... [--html FILE]... [--url URL]...
                               [--format terminal|json] [--brief] [--fail-on LEVEL]
               cspwarden rules

          check      analyse Content-Security-Policy values, read the way browsers read them
            POLICY     a policy string, e.g. "default-src 'self'; script-src 'nonce-abc'"
            --headers  a file of response headers (curl -sI output); reads both
                       Content-Security-Policy and Content-Security-Policy-Report-Only
            --html     an HTML file; reads <meta http-equiv="Content-Security-Policy">
            --url      fetch a page and read its headers and <meta> policies
            --format   terminal (default) or json
            --brief    terminal format: findings only, without the policy text and fixes
            --fail-on  lowest severity that makes the exit code 1: low, medium, high
                       (default), or none
          rules      list every rule with why it matters and how to fix it

        exit codes: 0 nothing at or above --fail-on, 1 at least one finding is, 2 usage
        error or an input that could not be read
        """;

    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        return RunAsync(args, Console.Out, Console.Error).GetAwaiter().GetResult();
    }

    private sealed class UsageException(string message) : Exception(message);

    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, HttpMessageHandler? handler = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        try
        {
            if (args.Length == 0)
            {
                throw new UsageException("no command given");
            }
            switch (args[0])
            {
                case "rules":
                    if (args.Length > 1)
                    {
                        throw new UsageException("rules takes no arguments");
                    }
                    await stdout.WriteAsync(ListRules()).ConfigureAwait(false);
                    return 0;
                case "check":
                    return await CheckAsync(args[1..], stdout, stderr, handler).ConfigureAwait(false);
                case "-h" or "--help" or "help":
                    await stdout.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 0;
                default:
                    throw new UsageException($"unknown command \"{args[0]}\"");
            }
        }
        catch (UsageException e)
        {
            await stderr.WriteLineAsync($"cspwarden: {e.Message}\n\n{Usage}").ConfigureAwait(false);
            return 2;
        }
    }

    public static string ListRules()
    {
        var sb = new StringBuilder();
        foreach (var r in Rules.All)
        {
            if (sb.Length > 0)
            {
                sb.Append('\n');
            }
            sb.Append(CultureInfo.InvariantCulture,
                $"{r.Id}  {Report.Label(r.Severity).ToUpperInvariant(),-7} {r.Title} ({r.Name})\n    why: {r.Why}\n    fix: {r.Fix}\n");
        }
        return sb.ToString();
    }

    private static async Task<int> CheckAsync(string[] args, TextWriter stdout, TextWriter stderr, HttpMessageHandler? handler)
    {
        var format = "terminal";
        var brief = false;
        Severity? failOn = Severity.High;
        var policyArgs = new List<string>();
        var headerFiles = new List<string>();
        var htmlFiles = new List<string>();
        var urls = new List<string>();

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            string? inline = null;
            var flag = arg;
            if (arg.StartsWith("--", StringComparison.Ordinal) && arg.Contains('=', StringComparison.Ordinal))
            {
                flag = arg[..arg.IndexOf('=', StringComparison.Ordinal)];
                inline = arg[(arg.IndexOf('=', StringComparison.Ordinal) + 1)..];
            }
            string Value()
            {
                if (inline is not null)
                {
                    return inline;
                }
                if (i + 1 >= args.Length)
                {
                    throw new UsageException($"{flag} needs a value");
                }
                return args[++i];
            }
            switch (flag)
            {
                case "--format":
                    format = Value();
                    if (format is not ("terminal" or "json"))
                    {
                        throw new UsageException($"unknown format \"{format}\"");
                    }
                    break;
                case "--brief":
                    brief = true;
                    break;
                case "--fail-on":
                    var level = Value();
                    failOn = level switch
                    {
                        "none" => null,
                        "low" => Severity.Low,
                        "medium" => Severity.Medium,
                        "high" => Severity.High,
                        _ => throw new UsageException($"unknown severity \"{level}\""),
                    };
                    break;
                case "--headers":
                    headerFiles.Add(Value());
                    break;
                case "--html":
                    htmlFiles.Add(Value());
                    break;
                case "--url":
                    urls.Add(Value());
                    break;
                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal))
                    {
                        throw new UsageException($"unknown option {arg}");
                    }
                    policyArgs.Add(arg);
                    break;
            }
        }
        if (policyArgs.Count + headerFiles.Count + htmlFiles.Count + urls.Count == 0)
        {
            throw new UsageException("nothing to check: give a policy, --headers, --html or --url");
        }

        var policies = new List<Policy>();
        var errors = new List<string>();
        var emptySources = new List<string>();
        for (var i = 0; i < policyArgs.Count; i++)
        {
            policies.Add(Policy.Parse(policyArgs[i], string.Create(CultureInfo.InvariantCulture, $"policy {i + 1}")));
        }
        foreach (var file in headerFiles)
        {
            Collect(() => Input.FromHeaders(Input.ReadFile(file), file), file, policies, errors, emptySources);
        }
        foreach (var file in htmlFiles)
        {
            Collect(() => Input.FromHtml(Input.ReadFile(file), file), file, policies, errors, emptySources);
        }
        foreach (var raw in urls)
        {
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            {
                errors.Add($"{raw}: not an absolute URL");
                continue;
            }
            try
            {
                var (found, final) = await Input.FromUrlAsync(uri, handler).ConfigureAwait(false);
                policies.AddRange(found);
                if (found.Count == 0)
                {
                    emptySources.Add(final.ToString());
                }
            }
            catch (InputException e)
            {
                errors.Add(e.Message);
            }
        }

        var findings = new List<Finding>();
        foreach (var source in emptySources)
        {
            findings.Add(new Finding("CSP000", Severity.High, source, null, "no Content-Security-Policy is set"));
        }
        foreach (var p in policies)
        {
            findings.AddRange(Rules.Run(p));
        }
        // Keep every policy that has findings or none, so the summary counts what was read.
        var placeholderPolicies = emptySources.Select(s => Policy.Parse("", s)).ToList();
        var result = new Result([.. placeholderPolicies, .. policies], findings, errors);

        foreach (var e in errors)
        {
            await stderr.WriteLineAsync($"cspwarden: {e}").ConfigureAwait(false);
        }
        await stdout.WriteAsync(format == "json" ? Report.Json(result) : Report.Terminal(result, brief)).ConfigureAwait(false);
        if (errors.Count > 0)
        {
            await stderr.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
                $"cspwarden: {errors.Count} input(s) could not be read and are not covered by the result above")).ConfigureAwait(false);
            return 2;
        }
        return failOn is { } threshold && findings.Any(f => f.Severity >= threshold) ? 1 : 0;
    }

    private static void Collect(Func<IReadOnlyList<Policy>> read, string name, List<Policy> policies, List<string> errors, List<string> empty)
    {
        try
        {
            var found = read();
            policies.AddRange(found);
            if (found.Count == 0)
            {
                empty.Add(name);
            }
        }
        catch (InputException e)
        {
            errors.Add(e.Message);
        }
    }
}

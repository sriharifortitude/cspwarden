# 0002. Each policy is judged alone, and no policy is a finding

**Status:** accepted

## Decision

When a response carries several policies (several headers, a comma-separated
header, a header plus a `<meta>`), each is analysed separately and its findings
carry its own origin (`headers.txt:4`, `page.html:5 <meta>`). A page, header
file or URL that yields **no** policy is reported as CSP000, a high finding, and
fails the run.

An input that cannot be read (a missing file, a connection that fails, a body
that is not UTF-8) is an error, goes to stderr, and makes the exit code 2. It
is never reported as "no findings".

## Reasoning

A browser enforces every policy it receives, and a resource must satisfy all of
them. The effective restriction is therefore the intersection, and a gap in one
policy can be closed by another. Computing that intersection correctly means
modelling every directive's interaction, which is a larger and riskier tool than
this one. Reporting per policy is honest about what it knows: each finding says
which policy it is about, and the README says it can over-report when a second
policy covers the gap.

An absent policy is the worst result and the easiest to miss, because there is
nothing to read. A tool that reports nothing for a page with no header looks like
a pass. CSP000 turns the absence into a finding, the same principle as exiting 2
for an unreadable input: a security check must never look clean because it saw
nothing.

## Costs

For a site that layers a strict header over a lax `<meta>`, the lax policy's
findings are true of that policy and irrelevant to what is enforced. The reader
has to know their delivery. The fetch (`--url`) follows up to five redirects and
reads one page; a policy set only on other paths, or only on authenticated
responses, is not seen.

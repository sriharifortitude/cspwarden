# 0001. Judge what the browser enforces, not what the string contains

**Status:** accepted

## Decision

Every rule asks what a browser actually does with the policy, using the CSP
Level 3 algorithms, not whether a risky token appears in the text:

- **Fallbacks.** A directive that is not set is governed by the next one in its
  fallback list (`script-src-elem` → `script-src` → `default-src`; `worker-src`
  → `child-src` → `script-src` → `default-src`). Some directives have no
  fallback at all: `base-uri`, `frame-ancestors`, `form-action`. The rules
  look up the *effective* directive.
- **What switches what off.** In a script list, `'unsafe-inline'` is ignored
  when the same list has a nonce, a hash or `'strict-dynamic'`. With
  `'strict-dynamic'`, host and scheme sources are ignored too. A rule that
  fires on the token alone would report a safe, modern policy, and one that
  never looks at the list would miss a broken one.
- **What browsers skip.** A repeated directive (the first wins), an unknown name,
  a keyword without quotes (a host called `self`), a missing semicolon (the next
  directive's name becomes a source), and the directives a `<meta>` policy cannot
  carry (`frame-ancestors`, `report-uri`, `sandbox`) are all dropped without a
  warning. They are findings in their own right (CSP009, CSP010), because the
  author believed a restriction was in force.

## Reasoning

CSP is the clearest case of a security control whose text and behaviour
diverge. `default-src 'self' 'unsafe-inline'` looks like two safe-sounding
tokens. `script-src 'unsafe-inline' 'nonce-abc'` looks like it allows inline
script and does not. A linter that greps for `unsafe-inline` is wrong in both
directions, and so is a human reviewer, which is the reason for building it.

## Costs

The tool depends on the specification, which has moved: CSP 2 and 3 differ, and
browsers ship parts of 3 at different times. Rules follow Level 3 and say so in
their text. A policy written for a browser that predates `'strict-dynamic'`
(and kept `'unsafe-inline'` as its fallback) is correct for that browser and
reported as correct here, but the finding text does not tell you which browsers
read it which way.

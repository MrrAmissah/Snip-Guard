# Security policy

Snip-Guard screens link destinations heuristically. A clean verdict is not
a guarantee that a page is safe, and the tool should not be the only line
of defence for money or credentials.

## Reporting a problem

If you find a way to make Snip-Guard pass a destination it should clearly
block, or block a legitimate destination, please open an issue with the
attack shape rewritten on a reserved `example` domain. Do not post live
phishing URLs.

## Safety of the tool itself

The analyzer never fetches, resolves, or follows submitted URLs, and the
app renders submitted URLs as text only. If you find a way for a submitted
URL to execute script, navigate the page, or leak data from the app, that
is a security bug: please report it the same way, with a proof of concept
on an `example` domain.

# Snip-Guard

A link-safety layer for the Snip shortener. Snip-Guard screens a destination
for phishing and impersonation signs before a short link resolves, and
explains every finding in plain language.

**Live demo:** https://mrramissah.github.io/Snip-Guard/

It is built for Ghanaian online trade first: the brand watchlist covers MTN
and MoMo, Telecel, AT, all 23 Bank of Ghana licensed banks, the Ghana Revenue Authority and
gov.gh, alongside global brands that show up in phishing. The checks
themselves are general.

**The link you paste is never opened.** Analysis is pure string inspection
that runs locally in your browser, or in Node if you use the library. There
are no network calls, no tracking, and no account.

![The checkpoint: a fictional MoMo impersonation link presented at the gate, BLOCKED sign with ENTRY REFUSED stamp, the address marked up beside a charge sheet](docs/screenshots/check-desktop.png)

## Verdicts

Every destination gets a risk score from 0 to 100 and one of three verdicts:

| Verdict | Default score | What Snip should do |
| --- | --- | --- |
| Allow | under 20 | Resolve normally |
| Warn | 20 to 49 | Show an interstitial naming the destination, with a way back |
| Block | 50 and above | Do not resolve. Keep the findings as the reason on record |

Thresholds are configurable, and domain allowlists and blocklists always
override the score. A blocklist match wins over an allowlist match.

An allow verdict means no strong warning signs were found in the address
itself. It is **not** proof that a page is honest. Heuristic screening
catches the shape of an attack; it cannot see page content, and a clean
domain can still be compromised. Pair it with user reporting and a takedown
process.

## What it checks

Each check that fires adds points and a named finding with a plain-language
explanation, worst first.

- **Dangerous and non-web schemes.** `javascript:`, `data:`, `file:` and
  friends are blocked outright. Short links resolve to web pages.
- **Brand impersonation.** A watched brand name in an unrelated domain
  (`mtn-momo-verify.example`), glued to a pressure word
  (`mtnmomoverify`, `securepaypal`), in a subdomain
  (`google.com.evil.example`), or in the page path. Official brand domains
  pass clean, including their real login pages.
- **Lookalike characters.** `paypa1`, `rnicrosoft`, `g00gle` and similar
  swaps are collapsed to the brand they imitate and blocked.
- **Typosquats.** Domains one or two edits away from a watched brand.
- **The @ trick.** `https://stanbicbank.com.gh@evil.example/` loads
  `evil.example`. Snip-Guard names the real host.
- **Punycode and non-English hosts** (`xn--...`), which can display as a
  familiar brand while pointing elsewhere.
- **IP address hosts**, including decimal and hex encoded forms.
- **Nested shorteners.** A destination that is itself a short link hides
  the final page behind a second hop.
- **Open redirect parameters** that bounce visitors to a different site.
- **Pressure words** in the address: verify, otp, pin, unlock, claim,
  bonus, airtime, and more, weighted and capped.
- **Credential-harvest paths** that combine login, verify, PIN, or OTP.
- **Free-hosting subdomains**, stacked subdomains, high-abuse TLDs,
  hyphen-stuffed and digit-heavy domains, random-looking names, unusual
  ports, percent-encoded hosts, double encoding, very long URLs, and plain
  http.

Brand tokens buried inside unrelated words do not fire: `pineapple.com`
is not an Apple impersonation. There is a test for that.

## Use the app

No build step and no dependencies. Serve the folder with anything static:

```sh
npm start          # python3 -m http.server 4173
# then open http://127.0.0.1:4173
```

Or open `index.html` from any static host (GitHub Pages, Netlify, Render,
nginx). ES modules need http(s) or a server, so opening the file directly
with `file://` will not load the scripts in most browsers.

In the app you can:

- Screen one destination and read the findings, then copy or download the
  report as JSON.
- Screen a pasted list in bulk and export CSV or JSON.
- Tune the warn and block thresholds, and manage allowlist and blocklist
  domains. Policy is saved in your browser only.
- Review check history (this browser only, capped at 200) and export it.

Submitted URLs are always rendered as text, never as clickable links.

Demo states for screenshots and review: `?demo=check`, `?demo=allow`,
`?demo=warn`, `?demo=bulk`, `?demo=policy`. Demo runs stay out of history.

![Bulk screening as a checkpoint manifest, verdict sign plates and the top count per destination](docs/screenshots/bulk-desktop.png)

![An official MTN Ghana domain allowed through the gate, green ALLOWED sign with ENTRY GRANTED stamp](docs/screenshots/allow-desktop.png)

![A nested shortener stopped with a WARNING sign and a charge sheet](docs/screenshots/warn-desktop.png)

![Gate rules beside the admitted and refused-entry registers](docs/screenshots/policy-desktop.png)

<p align="center">
  <img src="docs/screenshots/check-mobile.png" alt="Snip-Guard on a phone: present-a-link sheet above the BLOCKED sign" width="320">
</p>

## Use the library

The analyzer is a single dependency-free ES module, `js/analyzer.js`. It
runs in the browser and in Node 18+, and never fetches the URL, so it is
safe on untrusted input.

```js
import { analyzeUrl, analyzeBulk, resultsToCsv } from "./js/analyzer.js";

const result = analyzeUrl("https://mtn-momo-verify.example/login?otp=confirm", {
  warnAt: 20,          // optional, this is the default
  blockAt: 50,         // optional, this is the default
  allowlist: ["partner.example.com"],
  blocklist: ["known-bad.example"],
});

result.verdict;            // "block"
result.score;              // 100
result.host;               // "mtn-momo-verify.example"
result.registrableDomain;  // "mtn-momo-verify.example"
result.findings;           // [{ id, title, severity, points, detail }, ...]
result.override;           // null, "allowlist", or "blocklist"
result.officialBrand;      // "MTN Ghana" on official domains, else null

const results = analyzeBulk(pastedText, policy);   // one result per URL
const csv = resultsToCsv(results);                 // report-ready CSV
```

### Wiring it into a shortener

Screen at creation time, and again at resolve time, because policy and
lists change after a link is created:

```js
// When a short link is created
const check = analyzeUrl(destination, policy);
if (check.verdict === "block") {
  return reject(check.findings);       // show the creator why
}
saveLink({ destination, verdict: check.verdict, score: check.score });

// When a short link resolves
const recheck = analyzeUrl(link.destination, currentPolicy);
if (recheck.verdict === "block") return showBlockedPage(recheck);
if (recheck.verdict === "warn") return showInterstitial(link.destination, recheck);
return redirect(link.destination);
```

Store the findings with the link. When a user reports a link, the recorded
findings are the audit trail for why it was allowed, warned, or blocked.

## Tests

```sh
npm test
```

31 tests on Node's built-in runner cover official Ghanaian domains passing
clean, impersonation and lookalikes blocking, the @ trick, dangerous
schemes, punycode, nested shorteners, open redirects, threshold and list
overrides, bulk parsing, and CSV escaping.

## Project layout

```text
index.html            App shell: Check, Bulk, Policy and lists, History
css/styles.css        Checkpoint identity: black ground, sign plates, sheets
assets/fonts/         Self-hosted Archivo Black, Libre Franklin, IBM Plex Mono (OFL)
js/analyzer.js        The screening engine (pure, testable, reusable)
js/app.js             UI wiring, localStorage policy and history
tests/                Node test suite for the analyzer
docs/screenshots/     Real screenshots of the running app
```

Sample links in the app and tests use reserved `example` domains and are
fictional. The one real domain in the samples is an official brand domain
shown passing. Nothing in this repo links to a live phishing site.

## Roadmap

- Optional server-side enrichment for operators who want it: domain age,
  DNS and TLS checks, and known-bad feeds, behind the same verdict API.
  The local heuristic layer stays the default and works offline.
- A hosted interstitial page template for the warn verdict.
- More Ghanaian brand coverage as impersonation patterns show up, plus a
  simple format for community-submitted watchlist entries.
- Screenshot and page-content signals, clearly separated from the
  address-only score so the two are never confused.

## Contributing

Issues and pull requests are welcome. Two ground rules:

1. Never add a real malicious URL to the app, tests, or docs. Use reserved
   `example` domains for attack shapes.
2. New checks need tests, including a legitimate case that must keep
   passing. False positives on real Ghanaian businesses are the fastest
   way to make people ignore the tool.

## Licence

MIT. See [LICENSE](LICENSE).

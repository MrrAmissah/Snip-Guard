# Contributing to Snip-Guard

Thanks for helping make short links safer.

## Ground rules

1. Never add a real malicious URL to the app, tests, or docs. Use reserved
   `example` domains to show attack shapes, for example
   `mtn-momo-verify.example`.
2. Every new check needs tests, including at least one legitimate
   destination that must keep passing. False positives on real Ghanaian
   businesses are the fastest way to make people ignore the tool.
3. The analyzer stays pure and offline. It must never fetch, resolve, or
   follow the URL it is given. Network-based signals belong in a separate,
   optional layer.
4. Findings are written for a non-technical reader. Name what was seen and
   why it matters, in plain language.

## Running things

```sh
npm test     # analyzer test suite, Node built-in runner
npm start    # serve the app at http://127.0.0.1:4173
```

No build step and no dependencies. Please keep it that way unless there is
a strong reason.

## Adding a brand to the watchlist

Add an entry to `BRANDS` in `js/analyzer.js` with the official registrable
domains and the tokens attackers borrow. Add tests proving the official
domain passes clean and an impersonation is caught. Watch out for tokens
that appear inside ordinary words.

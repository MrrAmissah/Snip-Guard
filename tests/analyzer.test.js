import { test } from "node:test";
import assert from "node:assert/strict";

import {
  analyzeUrl,
  analyzeBulk,
  parseBulkInput,
  resultsToCsv,
  registrableDomain,
  editDistance,
  skeleton,
  DEFAULT_POLICY,
} from "../js/analyzer.js";

const ids = (result) => result.findings.map((f) => f.id);

/* Legitimate destinations must pass cleanly. */

test("official Ghana telecom and MoMo domains are allowed", () => {
  for (const url of [
    "https://www.mtn.com.gh/momo",
    "https://mtn.com.gh",
    "https://www.telecel.com.gh",
    "https://at.com.gh",
  ]) {
    const result = analyzeUrl(url);
    assert.equal(result.verdict, "allow", url);
    assert.equal(result.score, 0, url);
    assert.ok(result.officialBrand, url);
  }
});

test("official Ghana bank and government domains are allowed, login paths included", () => {
  for (const url of [
    // All 23 Bank of Ghana licensed universal banks (checked 2026-12-20)
    "https://www.absa.com.gh",
    "https://ghana.accessbankplc.com",
    "https://www.agricbank.com",
    "https://www.boaghana.com",
    "https://www.calbank.net",
    "https://www.cbg.com.gh",
    "https://www.ecobank.com",
    "https://fidelitybank.com.gh",
    "https://www.firstatlanticbank.com.gh",
    "https://www.fbnbankghana.com",
    "https://www.firstnationalbank.com.gh",
    "https://gcbbank.com.gh",
    "https://www.gtbghana.com",
    "https://www.nib-ghana.com",
    "https://www.omnibsic.com.gh",
    "https://www.prudentialbank.com.gh",
    "https://www.republicghana.com",
    "https://www.societegenerale.com.gh",
    "https://www.stanbicbank.com.gh/login",
    "https://www.sc.com/gh",
    "https://www.ubagroup.com",
    "https://www.myumbbank.com",
    "https://www.zenithbank.com.gh",
    "https://www.bog.gov.gh",
    "https://gra.gov.gh",
    "https://www.gov.gh",
  ]) {
    const result = analyzeUrl(url);
    assert.equal(result.verdict, "allow", url);
    assert.equal(result.score, 0, url);
  }
});

test("unverified lookalike bank domains are not treated as official", () => {
  // gtbank.com.gh / accessbank.com.gh / calbank.net.gh are not on the
  // Bank of Ghana list; fidelity.com is a different (US) company.
  for (const url of [
    "https://gtbank.com.gh/login",
    "https://accessbank.com.gh/login",
    "https://calbank.net.gh/login",
  ]) {
    const result = analyzeUrl(url);
    assert.notEqual(result.verdict, "allow", url);
    assert.equal(result.officialBrand, null, url);
  }
  assert.notEqual(analyzeUrl("https://www.fidelity.com").officialBrand, "Fidelity Bank Ghana");
});

test("ordinary small-business and global domains are allowed", () => {
  for (const url of [
    "https://accrabakery.com.gh/menu",
    "https://example.com/about",
    "https://www.paypal.com/signin",
    "https://login.microsoftonline.com",
    "https://pineapple.com/recipes",
    "https://example.com/pineapple-recipes",
  ]) {
    assert.equal(analyzeUrl(url).verdict, "allow", url);
  }
});

test("a missing scheme is treated as https", () => {
  const result = analyzeUrl("accrabakery.com.gh/menu");
  assert.equal(result.normalizedUrl, "https://accrabakery.com.gh/menu");
  assert.equal(result.verdict, "allow");
});

/* Impersonation and lookalikes must not pass. */

test("brand impersonation with pressure words is blocked", () => {
  const result = analyzeUrl("https://mtn-momo-verify.example/login?otp=confirm");
  assert.equal(result.verdict, "block");
  assert.ok(ids(result).includes("brand-in-domain"));
  assert.ok(ids(result).includes("suspicious-keywords"));
  assert.ok(ids(result).includes("credential-harvest-path"));
});

test("glued brand and pressure word is blocked", () => {
  assert.equal(analyzeUrl("https://mtnmomoverify.example/").verdict, "block");
  assert.equal(analyzeUrl("https://securepaypal.example/").verdict, "block");
  assert.equal(analyzeUrl("https://telecelcash.example/claim").verdict, "block");
});

test("lookalike character swaps are blocked", () => {
  for (const url of [
    "https://paypa1.example/secure",
    "https://rnicrosoft.example/",
    "https://g00gle.example/login",
  ]) {
    const result = analyzeUrl(url);
    assert.equal(result.verdict, "block", url);
    assert.ok(ids(result).includes("brand-lookalike"), url);
  }
});

test("typosquat spellings are caught", () => {
  const result = analyzeUrl("https://paypall.example/");
  assert.ok(ids(result).includes("brand-typosquat"));
  assert.notEqual(result.verdict, "allow");
});

test("brand name in a subdomain does not borrow trust", () => {
  const result = analyzeUrl("https://google.com.evil.example/");
  assert.ok(ids(result).includes("brand-in-subdomain"));
  assert.equal(result.host, "google.com.evil.example");
  assert.equal(result.registrableDomain, "evil.example");
  assert.notEqual(result.verdict, "allow");
});

test("brand name only in the path warns", () => {
  const result = analyzeUrl("https://example.com/paypal/login");
  assert.ok(ids(result).includes("brand-in-path"));
  assert.equal(result.verdict, "warn");
});

/* Authority and scheme tricks. */

test("the @ trick names the real host and blocks", () => {
  const result = analyzeUrl("https://stanbicbank.com.gh@evil.example/login");
  assert.equal(result.host, "evil.example");
  assert.ok(ids(result).includes("userinfo-trick"));
  assert.ok(ids(result).includes("brand-in-userinfo"));
  assert.equal(result.verdict, "block");
});

test("dangerous and non-web schemes are blocked outright", () => {
  for (const url of [
    "javascript:alert(1)",
    "data:text/html;base64,SGVsbG8=",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "ftp://example.com/file",
  ]) {
    const result = analyzeUrl(url);
    assert.equal(result.verdict, "block", url);
    assert.ok(result.score >= 90, url);
  }
});

test("empty and unparsable input is blocked with an explanation", () => {
  assert.equal(analyzeUrl("").verdict, "block");
  assert.equal(analyzeUrl("   ").verdict, "block");
  assert.equal(analyzeUrl("http://").verdict, "block");
  assert.equal(analyzeUrl("not a url at all").verdict, "block");
});

test("IP address hosts and plain http add up", () => {
  const result = analyzeUrl("http://192.0.2.10/login");
  assert.ok(ids(result).includes("ip-host"));
  assert.ok(ids(result).includes("plain-http"));
  assert.notEqual(result.verdict, "allow");
});

test("punycode hosts are flagged", () => {
  const result = analyzeUrl("https://xn--paypl-7na.example/login");
  assert.ok(ids(result).includes("punycode-host"));
  assert.notEqual(result.verdict, "allow");
});

test("nested shorteners warn because the destination is hidden", () => {
  const result = analyzeUrl("https://bit.ly/example");
  assert.ok(ids(result).includes("nested-shortener"));
  assert.equal(result.verdict, "warn");
});

test("open redirect parameters are flagged with the target host", () => {
  const result = analyzeUrl("https://my-shop.example/redirect?url=https://evil.example/phish");
  assert.ok(ids(result).includes("open-redirect"));
  assert.match(result.findings.find((f) => f.id === "open-redirect").detail, /evil\.example/);
});

test("free-hosting subdomains borrowing a brand are blocked", () => {
  const result = analyzeUrl("https://mtn-momo-verify.netlify.app/login");
  assert.ok(ids(result).includes("free-hosting"));
  assert.equal(result.verdict, "block");
});

test("stacked subdomains, high-abuse endings, ports, and long URLs score", () => {
  assert.ok(ids(analyzeUrl("https://a.b.c.example.com/")).includes("excessive-subdomains"));
  assert.ok(ids(analyzeUrl("https://cheap-airtime.example.xyz/")).includes("suspicious-tld"));
  assert.ok(ids(analyzeUrl("https://example.com:8443/login")).includes("nonstandard-port"));
  const long = `https://example.com/${"a".repeat(130)}`;
  assert.ok(ids(analyzeUrl(long)).includes("very-long-url"));
});

/* Policy: thresholds and lists. */

test("default thresholds are warn 20, block 50", () => {
  assert.equal(DEFAULT_POLICY.warnAt, 20);
  assert.equal(DEFAULT_POLICY.blockAt, 50);
});

test("custom thresholds move the verdict", () => {
  const url = "https://bit.ly/example"; // scores 26 by default
  assert.equal(analyzeUrl(url).verdict, "warn");
  assert.equal(analyzeUrl(url, { warnAt: 30, blockAt: 80 }).verdict, "allow");
  assert.equal(analyzeUrl(url, { warnAt: 10, blockAt: 26 }).verdict, "block");
});

test("allowlist overrides the score but keeps findings", () => {
  const result = analyzeUrl("https://mtn-momo-verify.example/login", {
    allowlist: ["mtn-momo-verify.example"],
  });
  assert.equal(result.verdict, "allow");
  assert.equal(result.override, "allowlist");
  assert.ok(result.score > 0);
  assert.ok(ids(result).includes("brand-in-domain"));
});

test("allowlist covers subdomains of a listed domain", () => {
  const result = analyzeUrl("https://login.partner.example.com/", {
    allowlist: ["partner.example.com"],
  });
  assert.equal(result.override, "allowlist");
});

test("blocklist overrides a clean score", () => {
  const result = analyzeUrl("https://accrabakery.com.gh/menu", {
    blocklist: ["accrabakery.com.gh"],
  });
  assert.equal(result.verdict, "block");
  assert.equal(result.override, "blocklist");
  assert.equal(result.score, 100);
});

test("blocklist wins when a domain is on both lists", () => {
  const result = analyzeUrl("https://example.com/", {
    allowlist: ["example.com"],
    blocklist: ["example.com"],
  });
  assert.equal(result.verdict, "block");
});

test("findings are sorted worst first", () => {
  const result = analyzeUrl("https://mtn-momo-verify.example/login?otp=confirm");
  const points = result.findings.map((f) => f.points);
  assert.deepEqual(points, [...points].sort((a, b) => b - a));
});

/* Bulk input and export. */

test("bulk parsing splits lines, spaces, and commas, and strips wrappers", () => {
  assert.deepEqual(
    parseBulkInput("https://a.example\nhttps://b.example, https://c.example\n<https://d.example>"),
    ["https://a.example", "https://b.example", "https://c.example", "https://d.example"],
  );
  assert.deepEqual(parseBulkInput(""), []);
  assert.deepEqual(parseBulkInput(null), []);
});

test("bulk analysis applies one policy to every entry", () => {
  const results = analyzeBulk(
    "https://www.mtn.com.gh/momo\nmtn-momo-verify.example/login\nhttps://bit.ly/example",
  );
  assert.deepEqual(results.map((r) => r.verdict), ["allow", "block", "warn"]);
});

test("CSV export escapes commas and quotes", () => {
  const csv = resultsToCsv([analyzeUrl('https://example.com/?q="a,b"')]);
  const [header, row] = csv.trim().split("\n");
  assert.equal(header, "input,normalized_url,host,score,verdict,override,findings");
  assert.ok(row.includes('""a,b""'), row);
});

/* Helpers. */

test("registrable domain handles Ghanaian multi-part suffixes", () => {
  assert.equal(registrableDomain("www.mtn.com.gh"), "mtn.com.gh");
  assert.equal(registrableDomain("login.stanbicbank.com.gh"), "stanbicbank.com.gh");
  assert.equal(registrableDomain("a.b.example.com"), "example.com");
  assert.equal(registrableDomain("example.co.uk"), "example.co.uk");
});

test("edit distance and skeleton behave", () => {
  assert.equal(editDistance("paypal", "paypal"), 0);
  assert.equal(editDistance("paypall", "paypal"), 1);
  assert.ok(editDistance("bakery", "paypal") > 2);
  assert.equal(skeleton("paypa1"), "paypal");
  assert.equal(skeleton("rnicrosoft"), "microsoft");
  assert.equal(skeleton("g00gle"), "google");
});

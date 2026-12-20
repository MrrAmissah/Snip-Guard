/**
 * Snip-Guard analyzer.
 *
 * Pure, dependency-free heuristic screening for link destinations.
 * It never fetches, resolves, or follows the URL it is given, so it is
 * safe to run on untrusted input in a browser, in Node, or inside a
 * shortener's resolve path.
 *
 * A verdict is a screening signal, not proof that a link is safe or
 * malicious. Pair it with allowlists, user reporting, and takedown
 * processes in production.
 */

export const DEFAULT_POLICY = Object.freeze({
  warnAt: 20,
  blockAt: 50,
  allowlist: [],
  blocklist: [],
});

/**
 * Brands that are commonly impersonated in Ghanaian online trade and
 * beyond. `domains` are official registrable domains; a host on one of
 * them is treated as the real brand. `tokens` are the strings attackers
 * borrow. Short tokens (under 4 characters) are matched exactly as a
 * whole label only, never by edit distance, to avoid false positives.
 */
export const BRANDS = Object.freeze([
  // Ghana: telecoms and mobile money
  { name: "MTN Ghana", tokens: ["mtn", "mtnmomo", "mtnmobilemoney"], domains: ["mtn.com.gh", "mtn.com"] },
  { name: "MTN MoMo", tokens: ["momo", "mtnmomo"], domains: ["mtn.com.gh", "momo.mtn.com"] },
  { name: "Telecel Ghana", tokens: ["telecel", "telecelghana", "telecelcash"], domains: ["telecel.com.gh", "telecel.com"] },
  { name: "AT Ghana", tokens: ["airteltigo", "atmoney", "atghana"], domains: ["at.com.gh", "airteltigo.com.gh"] },
  { name: "Vodafone", tokens: ["vodafone"], domains: ["vodafone.com", "vodafone.com.gh"] },
  // Ghana: banks. Official domains checked against the Bank of Ghana
  // registered-institutions list (bog.gov.gh, checked 2026-12-20).
  // All 23 licensed universal banks are covered.
  { name: "Absa Bank Ghana", tokens: ["absa", "absabank"], domains: ["absa.com.gh", "absa.africa"] },
  { name: "Access Bank Ghana", tokens: ["accessbank"], domains: ["accessbankplc.com"] },
  { name: "Agricultural Development Bank", tokens: ["agricbank", "adbghana"], domains: ["agricbank.com"] },
  { name: "Bank of Africa Ghana", tokens: ["bankofafrica", "boaghana"], domains: ["boaghana.com"] },
  { name: "CalBank", tokens: ["calbank"], domains: ["calbank.net"] },
  { name: "Consolidated Bank Ghana", tokens: ["consolidatedbankghana", "cbg"], domains: ["cbg.com.gh"] },
  { name: "Ecobank Ghana", tokens: ["ecobank"], domains: ["ecobank.com"] },
  { name: "Fidelity Bank Ghana", tokens: ["fidelitybank"], domains: ["fidelitybank.com.gh"] },
  { name: "First Atlantic Bank", tokens: ["firstatlanticbank"], domains: ["firstatlanticbank.com.gh"] },
  { name: "FirstBank Ghana", tokens: ["fbnbankghana", "firstbankghana"], domains: ["fbnbankghana.com"] },
  { name: "First National Bank Ghana", tokens: ["firstnationalbank"], domains: ["firstnationalbank.com.gh"] },
  { name: "GCB Bank", tokens: ["gcbbank", "gcb"], domains: ["gcbbank.com.gh"] },
  { name: "GTBank Ghana", tokens: ["gtbank", "gtbghana", "guarantytrust"], domains: ["gtbghana.com", "gtbank.com"] },
  { name: "National Investment Bank", tokens: ["nibghana", "nib"], domains: ["nib-ghana.com"] },
  { name: "OmniBSIC Bank Ghana", tokens: ["omnibsic"], domains: ["omnibsic.com.gh"] },
  { name: "Prudential Bank Ghana", tokens: ["prudentialbank"], domains: ["prudentialbank.com.gh"] },
  { name: "Republic Bank Ghana", tokens: ["republicbank", "republicghana"], domains: ["republicghana.com"] },
  { name: "Societe Generale Ghana", tokens: ["societegenerale", "socgen"], domains: ["societegenerale.com.gh"] },
  { name: "Stanbic Bank Ghana", tokens: ["stanbic", "stanbicbank"], domains: ["stanbicbank.com.gh"] },
  { name: "Standard Chartered Ghana", tokens: ["standardchartered", "stanchart"], domains: ["sc.com", "standardchartered.com"] },
  { name: "UBA Ghana", tokens: ["ubagroup", "ubaghana", "uba"], domains: ["ubagroup.com"] },
  { name: "Universal Merchant Bank", tokens: ["myumbbank", "universalmerchantbank"], domains: ["myumbbank.com"] },
  { name: "Zenith Bank Ghana", tokens: ["zenithbank"], domains: ["zenithbank.com.gh", "zenithbank.com"] },
  { name: "Barclays", tokens: ["barclays"], domains: ["barclays.com", "barclays.co.uk"] },
  { name: "HSBC", tokens: ["hsbc"], domains: ["hsbc.com", "hsbc.co.uk"] },
  // Ghana: government and revenue
  { name: "Bank of Ghana", tokens: ["bankofghana", "bog"], domains: ["bog.gov.gh"] },
  { name: "Ghana Revenue Authority", tokens: ["gra", "ghanarevenue", "ghanarevenueauthority"], domains: ["gra.gov.gh"] },
  { name: "Government of Ghana", tokens: ["ghana.gov", "govghana"], domains: ["gov.gh", "ghana.gov.gh"] },
  // Global brands commonly used in phishing
  { name: "PayPal", tokens: ["paypal"], domains: ["paypal.com", "paypal.me", "paypalobjects.com"] },
  { name: "Google", tokens: ["google", "gmail"], domains: ["google.com", "google.com.gh", "gmail.com"] },
  { name: "Microsoft", tokens: ["microsoft", "outlook", "office365"], domains: ["microsoft.com", "microsoftonline.com", "outlook.com", "live.com", "office.com"] },
  { name: "Apple", tokens: ["apple", "icloud"], domains: ["apple.com", "icloud.com"] },
  { name: "Amazon", tokens: ["amazon"], domains: ["amazon.com", "amazon.co.uk"] },
  { name: "Facebook", tokens: ["facebook"], domains: ["facebook.com", "fb.com", "fbcdn.net"] },
  { name: "Instagram", tokens: ["instagram"], domains: ["instagram.com"] },
  { name: "WhatsApp", tokens: ["whatsapp"], domains: ["whatsapp.com", "wa.me", "whatsapp.net"] },
  { name: "Netflix", tokens: ["netflix"], domains: ["netflix.com"] },
  { name: "Binance", tokens: ["binance"], domains: ["binance.com"] },
  { name: "Coinbase", tokens: ["coinbase"], domains: ["coinbase.com"] },
  { name: "Mastercard", tokens: ["mastercard"], domains: ["mastercard.com"] },
  { name: "Visa", tokens: ["visa"], domains: ["visa.com"] },
  { name: "DHL", tokens: ["dhl"], domains: ["dhl.com"] },
  { name: "FedEx", tokens: ["fedex"], domains: ["fedex.com"] },
]);

const SHORTENER_HOSTS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly",
  "shorturl.at", "is.gd", "buff.ly", "rebrand.ly", "bl.ink", "short.io",
  "tiny.cc", "yourls.org", "s.id", "lnkd.in", "qr.ae", "v.gd",
]);

const FREE_HOST_SUFFIXES = [
  "000webhostapp.com", "weebly.com", "blogspot.com", "wordpress.com",
  "github.io", "netlify.app", "vercel.app", "firebaseapp.com", "web.app",
  "pages.dev", "glitch.me", "repl.co", "wixsite.com", "sites.google.com",
  "herokuapp.com", "onrender.com", "surge.sh",
];

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "loan", "work", "party", "science",
  "trade", "webcam", "gq", "cf", "tk", "ml", "ga", "buzz", "rest", "quest",
  "cam", "country", "kim", "men", "date", "racing", "win", "bid", "stream",
]);

/** Multi-part public suffixes we need for registrable-domain maths. */
const MULTI_SUFFIXES = new Set([
  "com.gh", "gov.gh", "org.gh", "net.gh", "edu.gh", "mil.gh",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.ng", "org.ng", "gov.ng",
  "co.ke", "or.ke", "go.ke", "com.au", "net.au", "org.au",
  "co.za", "org.za", "com.br", "com.mx", "co.in", "com.sg", "com.hk",
]);

const KEYWORDS = [
  { word: "otp", points: 12 }, { word: "pin", points: 12 },
  { word: "password", points: 12 }, { word: "passwd", points: 12 },
  { word: "verify", points: 10 }, { word: "verification", points: 10 },
  { word: "login", points: 8 }, { word: "signin", points: 8 },
  { word: "secure", points: 8 }, { word: "security", points: 6 },
  { word: "account", points: 6 }, { word: "update", points: 6 },
  { word: "confirm", points: 8 }, { word: "unlock", points: 10 },
  { word: "suspended", points: 10 }, { word: "wallet", points: 8 },
  { word: "momo", points: 10 }, { word: "airtime", points: 8 },
  { word: "reward", points: 8 }, { word: "bonus", points: 8 },
  { word: "free", points: 6 }, { word: "claim", points: 8 },
  { word: "refund", points: 8 }, { word: "billing", points: 8 },
  { word: "banking", points: 8 }, { word: "customer", points: 4 },
  { word: "support", points: 4 }, { word: "alert", points: 6 },
];

const REDIRECT_PARAMS = [
  "url", "redirect", "redirect_uri", "return", "returnurl", "next",
  "continue", "destination", "dest", "target", "goto", "link", "out",
  "forward", "callback", "r", "u",
];

const DANGEROUS_SCHEMES = ["javascript:", "data:", "vbscript:", "file:", "blob:"];

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function severityFor(points) {
  if (points >= 50) return "critical";
  if (points >= 28) return "high";
  if (points >= 14) return "medium";
  if (points > 0) return "low";
  return "info";
}

function finding(id, title, points, detail) {
  return { id, title, severity: severityFor(points), points, detail };
}

/** Classic Levenshtein edit distance, with an early exit above `max`. */
export function editDistance(a, b, max = 3) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    const row = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j += 1) {
      row[j] = Math.min(
        prev[j] + 1,
        row[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      rowMin = Math.min(rowMin, row[j]);
    }
    if (rowMin > max) return max + 1;
    prev = row;
  }
  return prev[b.length];
}

/**
 * Collapse common lookalike substitutions so paypa1, rnicrosoft and
 * g00gle compare equal to the brands they imitate.
 */
export function skeleton(value) {
  return value
    .toLowerCase()
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/cl/g, "d")
    .replace(/[0]/g, "o")
    .replace(/[1|]/g, "l")
    .replace(/[3]/g, "e")
    .replace(/[4@]/g, "a")
    .replace(/[5$]/g, "s")
    .replace(/[7]/g, "t")
    .replace(/[8]/g, "b")
    .replace(/[^a-z]/g, "");
}

/** Registrable domain ("example.com.gh") for a hostname, best effort. */
export function registrableDomain(host) {
  const clean = host.toLowerCase().replace(/\.$/, "");
  const labels = clean.split(".").filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_SUFFIXES.has(lastTwo)) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

function hostParts(host) {
  const registrable = registrableDomain(host);
  const labels = host.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  const regLabels = registrable.split(".");
  const subLabels = labels.slice(0, labels.length - regLabels.length);
  return {
    labels,
    registrable,
    mainLabel: regLabels[0] || "",
    tld: labels[labels.length - 1] || "",
    subLabels,
  };
}

function isIpHost(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(":") || host.startsWith("[")) return true; // IPv6 literal
  // Decimal / hex encoded IPv4, e.g. http://2130706433/ or http://0x7f000001/
  if (/^\d{8,10}$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) return true;
  return false;
}

function normaliseListEntry(entry) {
  return String(entry || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
}

function listMatch(host, list) {
  if (!host || !Array.isArray(list)) return null;
  const cleanHost = host.toLowerCase().replace(/\.$/, "");
  for (const raw of list) {
    const entry = normaliseListEntry(raw);
    if (!entry) continue;
    if (cleanHost === entry || cleanHost.endsWith(`.${entry}`)) return entry;
  }
  return null;
}


const BRAND_AFFIXES = [
  "secure", "login", "verify", "account", "online", "bank", "banking",
  "pay", "payment", "wallet", "gh", "ghana", "official", "support",
  "help", "customer", "service", "services", "update", "confirm",
  "alert", "mobile", "money", "cash", "store", "shop", "app", "web",
  "portal", "signin", "auth", "billing", "claim", "reward", "bonus",
  "free", "promo", "momo", "otp", "pin",
];

/**
 * True when a label borrows a brand token as a recognisable part:
 * the whole label, a hyphen segment, or glued to a pressure word
 * (paypalsecure, securepaypal, mtnmomoverify). A token buried inside
 * an unrelated word (pineapple) does not count.
 */
function labelBorrowsToken(label, token) {
  const segments = label.toLowerCase().split("-").filter(Boolean);
  return segments.some((segment) => {
    if (segment === token) return true;
    if (token.length < 4) return false;
    return BRAND_AFFIXES.some((affix) =>
      segment === token + affix || segment === affix + token);
  });
}

function officialBrandFor(host) {
  const clean = host.toLowerCase().replace(/\.$/, "");
  for (const brand of BRANDS) {
    for (const domain of brand.domains) {
      if (clean === domain || clean.endsWith(`.${domain}`)) return brand;
    }
  }
  return null;
}

/**
 * Analyse one URL.
 *
 * @param {string} input  The destination to screen. A missing scheme is
 *   assumed to be https. The URL is parsed only; it is never fetched.
 * @param {object} [options]
 * @param {number} [options.warnAt]   Score at or above which to warn.
 * @param {number} [options.blockAt]  Score at or above which to block.
 * @param {string[]} [options.allowlist] Domains that always pass.
 * @param {string[]} [options.blocklist] Domains that always block.
 * @returns {{input:string, normalizedUrl:string|null, host:string|null,
 *   registrableDomain:string|null, score:number,
 *   verdict:"allow"|"warn"|"block", findings:Array, override:string|null,
 *   officialBrand:string|null}}
 */
export function analyzeUrl(input, options = {}) {
  const warnAt = clampThreshold(options.warnAt, DEFAULT_POLICY.warnAt);
  const blockAt = Math.max(warnAt + 1, clampThreshold(options.blockAt, DEFAULT_POLICY.blockAt));
  const raw = String(input ?? "").trim();

  const base = {
    input: raw,
    normalizedUrl: null,
    host: null,
    registrableDomain: null,
    score: 0,
    verdict: "block",
    findings: [],
    override: null,
    officialBrand: null,
  };

  if (!raw) {
    base.findings = [finding("empty-input", "No URL supplied", 100,
      "Enter a destination URL to screen it.")];
    base.score = 100;
    return finish(base, warnAt, blockAt);
  }

  const lowerRaw = raw.toLowerCase();
  const dangerous = DANGEROUS_SCHEMES.find((scheme) => lowerRaw.startsWith(scheme));
  if (dangerous) {
    base.findings = [finding("dangerous-scheme", "Dangerous scheme", 100,
      `The link uses the ${dangerous} scheme, which can run code or embed content instead of opening a web page. A short link should never resolve to this.`)];
    base.score = 100;
    return finish(base, warnAt, blockAt);
  }

  const schemeMatch = lowerRaw.match(/^([a-z][a-z0-9+.-]*):/);
  if (schemeMatch && !["http", "https"].includes(schemeMatch[1])) {
    base.findings = [finding("unsupported-scheme", "Non-web scheme", 90,
      `The link uses the ${schemeMatch[1]}: scheme. Snip destinations should be http or https web addresses.`)];
    base.score = 90;
    return finish(base, warnAt, blockAt);
  }

  const withScheme = schemeMatch ? raw : `https://${raw}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    base.findings = [finding("invalid-url", "Not a valid URL", 100,
      "This could not be parsed as a web address. Check for spaces or missing parts, then try again.")];
    base.score = 100;
    return finish(base, warnAt, blockAt);
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || (!host.includes(".") && host !== "localhost" && !isIpHost(host))) {
    base.normalizedUrl = url.href;
    base.host = host || null;
    base.findings = [finding("invalid-host", "Host has no domain", 100,
      "The address has no recognisable domain name, so there is no destination to trust.")];
    base.score = 100;
    return finish(base, warnAt, blockAt);
  }

  base.normalizedUrl = url.href;
  base.host = host;
  const parts = hostParts(host);
  base.registrableDomain = isIpHost(host) ? host : parts.registrable;

  const findings = [];
  const add = (id, title, points, detail) => findings.push(finding(id, title, points, detail));

  // --- List overrides -------------------------------------------------
  const blockedBy = listMatch(host, options.blocklist);
  const allowedBy = listMatch(host, options.allowlist);
  if (blockedBy) {
    base.override = "blocklist";
    add("blocklisted", "On your blocklist", 100,
      `${blockedBy} is on the blocklist, so this destination is blocked regardless of its score.`);
    base.findings = findings;
    base.score = 100;
    return finish(base, warnAt, blockAt);
  }

  const official = officialBrandFor(host);
  base.officialBrand = official ? official.name : null;
  const isGovGh = host === "gov.gh" || host.endsWith(".gov.gh");

  // --- Transport and authority tricks --------------------------------
  if (url.protocol === "http:") {
    add("plain-http", "No encryption (http)", 12,
      "The destination uses plain http, so anything typed there can be read or changed in transit. Banks and MoMo services use https.");
  }
  if (url.username || url.password) {
    add("userinfo-trick", "Fake address before the @ sign", 48,
      `Everything before the @ sign is decoration. The real destination is ${host}, not the name shown before it.`);
  }
  if (isIpHost(host)) {
    add("ip-host", "Raw IP address host", 36,
      "The destination is a numeric IP address instead of a named domain. Legitimate services that ask for money or logins use named domains.");
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    add("nonstandard-port", "Unusual port", 16,
      `The link points at port ${url.port}. Public websites almost always use the standard ports, 80 for http and 443 for https.`);
  }
  if (/%[0-9a-f]{2}/i.test(raw.split("/")[2] || "")) {
    add("encoded-host", "Encoded characters in the host", 24,
      "The domain part of the address is percent-encoded, a trick used to hide the real destination from a quick read.");
  }
  if (/[^\x00-\x7F]/.test(raw.split(/[/:?#]/)[schemeMatch ? 2 : 0] || "")) {
    add("unicode-host", "Non-English characters in the domain", 30,
      "The domain contains characters outside plain English letters. Lookalike letters from other alphabets can make a fake domain read as a real brand.");
  }
  if (host.split(".").some((label) => label.startsWith("xn--"))) {
    add("punycode-host", "Punycode domain (xn--)", 30,
      "This is an internationalised domain in punycode form. It may display as a familiar brand name while pointing somewhere else.");
  }

  // --- Brand impersonation -------------------------------------------
  const hostText = host.replace(/[^a-z0-9]/g, "");
  const subText = parts.subLabels.join("").replace(/[^a-z0-9]/g, "");
  const mainSkeleton = skeleton(parts.mainLabel);
  const pathText = `${url.pathname} ${url.search}`.toLowerCase();
  let brandHit = null;

  if (!official && !isIpHost(host)) {
    for (const brand of BRANDS) {
      for (const token of brand.tokens) {
        const tokenSkeleton = skeleton(token);
        const inMain = labelBorrowsToken(parts.mainLabel, token)
          || labelBorrowsToken(skeleton(parts.mainLabel), tokenSkeleton);
        const inSub = token.length >= 4
          && parts.subLabels.some((label) => labelBorrowsToken(label, token));
        const lookalike = token.length >= 4
          && parts.mainLabel.replace(/-/g, "") !== token
          && mainSkeleton === tokenSkeleton;
        const nearMiss = token.length >= 4
          && parts.mainLabel.length >= 4
          && editDistance(parts.mainLabel.replace(/-/g, ""), token, 2) === 1
          || (token.length >= 8
            && editDistance(parts.mainLabel.replace(/-/g, ""), token, 2) === 2);

        if (lookalike) {
          brandHit = { brand, kind: "lookalike" };
          add("brand-lookalike", `Lookalike of ${brand.name}`, 56,
            `${parts.registrable} swaps in lookalike characters to read as ${brand.name}. The real ${brand.name} domain is ${brand.domains[0]}.`);
          break;
        }
        if (inMain) {
          brandHit = { brand, kind: "in-domain" };
          add("brand-in-domain", `${brand.name} name in an unrelated domain`, 52,
            `The domain ${parts.registrable} borrows the ${brand.name} name but is not an official ${brand.name} domain (${brand.domains[0]}).`);
          break;
        }
        if (nearMiss) {
          brandHit = { brand, kind: "typosquat" };
          add("brand-typosquat", `Near-miss spelling of ${brand.name}`, 50,
            `${parts.registrable} is one or two letters away from ${brand.name}. Typosquat domains catch people who misread or mistype the real address (${brand.domains[0]}).`);
          break;
        }
        if (inSub) {
          brandHit = { brand, kind: "in-subdomain" };
          add("brand-in-subdomain", `${brand.name} name in a subdomain`, 50,
            `The ${brand.name} name appears in a subdomain, but subdomains are free to create. The site that actually loads is ${parts.registrable}, not ${brand.domains[0]}.`);
          break;
        }
      }
      if (brandHit) break;
    }

    if (!brandHit) {
      for (const brand of BRANDS) {
        const pathSegments = pathText.split(/[^a-z0-9]+/).filter(Boolean);
        const token = brand.tokens.find((t) => t.length >= 5
          && pathSegments.some((segment) => labelBorrowsToken(segment, t)));
        if (token) {
          brandHit = { brand, kind: "in-path" };
          add("brand-in-path", `${brand.name} name in the page path`, 26,
            `The page path mentions ${brand.name}, but the site itself is ${parts.registrable}. Brand names in a path cost nothing to add.`);
          break;
        }
      }
    }
  }

  if (url.username) {
    const userText = safeDecode(url.username).toLowerCase().replace(/[^a-z0-9]/g, "");
    const borrowed = BRANDS.find((brand) =>
      brand.tokens.some((token) => token.length >= 4 && userText.includes(token)));
    if (borrowed && !official) {
      add("brand-in-userinfo", `${borrowed.name} name before the @ sign`, 30,
        `The name before the @ sign borrows ${borrowed.name} to look official. Browsers ignore it and load ${host}.`);
    }
  }

  // --- Keyword pressure ----------------------------------------------
  const haystack = `${host} ${pathText}`.replace(/[^a-z]/g, " ");
  const matched = KEYWORDS.filter(({ word }) =>
    new RegExp(`(^| )${word}( |$)`).test(haystack)
    || hostText.includes(word) && word.length >= 5);
  if (matched.length && !official && !isGovGh) {
    const points = Math.min(30, matched.reduce((sum, k) => sum + k.points, 0));
    const words = [...new Set(matched.map((k) => k.word))].slice(0, 5).join(", ");
    add("suspicious-keywords", "Pressure words in the address", points,
      `The address leans on words like ${words}. Real services rarely need to put urgency or credential words in the URL itself.`);
  }

  const harvestWords = ["login", "signin", "verify", "otp", "pin", "password", "confirm"]
    .filter((word) => pathText.includes(word));
  if (harvestWords.length >= 2 && !official) {
    add("credential-harvest-path", "Credential-harvest page pattern", 28,
      `The path combines ${harvestWords.slice(0, 3).join(" and ")}, the shape of a page built to collect logins, PINs, or one-time codes.`);
  }

  // --- Host shape -----------------------------------------------------
  if (parts.subLabels.length >= 3) {
    add("excessive-subdomains", "Stacked subdomains", 16,
      `The address stacks ${parts.subLabels.length} subdomains in front of ${parts.registrable}. Deep stacks are used to push the real domain out of sight on a phone screen.`);
  }
  if (SUSPICIOUS_TLDS.has(parts.tld)) {
    add("suspicious-tld", `High-abuse ending (.${parts.tld})`, 16,
      `Domains ending in .${parts.tld} are cheap and heavily used for throwaway phishing sites. It is a signal, not proof.`);
  }
  if (SHORTENER_HOSTS.has(parts.registrable) || SHORTENER_HOSTS.has(host)) {
    add("nested-shortener", "Another shortener inside the link", 26,
      "The destination is itself a shortened link, so the final page is hidden behind a second hop. Snip should resolve to a visible destination.");
  }
  const freeHost = FREE_HOST_SUFFIXES.find((suffix) =>
    host === suffix || host.endsWith(`.${suffix}`));
  if (freeHost && !official) {
    add("free-hosting", "Free-hosting subdomain", brandHit ? 20 : 8,
      `The page lives on a free ${freeHost} subdomain that anyone can register in minutes${brandHit ? ", while borrowing a brand name" : ""}.`);
  }
  const hyphenCount = (parts.mainLabel.match(/-/g) || []).length;
  const digitCount = (parts.mainLabel.match(/\d/g) || []).length;
  if (hyphenCount >= 3) {
    add("many-hyphens", "Hyphen-stuffed domain", 12,
      `The domain name uses ${hyphenCount} hyphens. Real brands keep their domains short; stuffed hyphens usually mean words were added to look official.`);
  }
  if (digitCount >= 3 && digitCount / Math.max(1, parts.mainLabel.length) > 0.3) {
    add("many-digits", "Digit-heavy domain", 10,
      "A large share of the domain name is digits, which is uncommon for a real service and common for generated throwaway domains.");
  }
  if (parts.mainLabel.length >= 10 && !official) {
    const vowels = (parts.mainLabel.match(/[aeiou]/g) || []).length;
    const consonantRun = /[^aeiou0-9-]{6,}/.test(parts.mainLabel);
    if (vowels / parts.mainLabel.length < 0.18 || consonantRun) {
      add("random-looking-host", "Random-looking domain name", 10,
        `${parts.mainLabel} reads like generated text rather than a name a business chose. Generated domains are a hallmark of bulk phishing.`);
    }
  }
  if (raw.length > 120) {
    add("very-long-url", "Very long URL", 16,
      `The address is ${raw.length} characters long. Length hides the real domain and the page's intent, especially on mobile.`);
  } else if (raw.length > 75) {
    add("long-url", "Long URL", 8,
      `The address is ${raw.length} characters long, long enough to push the meaningful parts out of view.`);
  }
  if (/%25[0-9a-f]{2}/i.test(raw)) {
    add("double-encoding", "Double-encoded characters", 14,
      "Parts of the address are encoded twice, which can slip a destination past filters that decode only once.");
  }

  // --- Redirect parameters -------------------------------------------
  for (const [key, value] of url.searchParams.entries()) {
    if (!REDIRECT_PARAMS.includes(key.toLowerCase())) continue;
    const decoded = safeDecode(value);
    const looksLikeUrl = /^(https?:)?\/\//i.test(decoded)
      || /^[a-z0-9-]+(\.[a-z]{2,})+([/?#]|$)/i.test(decoded);
    if (!looksLikeUrl) continue;
    let targetHost = null;
    try {
      targetHost = new URL(decoded.startsWith("//") ? `https:${decoded}` : decoded).hostname;
    } catch {
      try { targetHost = new URL(`https://${decoded}`).hostname; } catch { /* ignore */ }
    }
    if (targetHost && targetHost !== host) {
      add("open-redirect", "Redirect to a different site", 26,
        `The ${key} parameter sends visitors on to ${targetHost}. Open redirects let a trusted-looking link land on an attacker's page.`);
      break;
    }
  }

  // --- Positive signals (info only, no points) ------------------------
  if (official) {
    add("official-domain", `Official ${official.name} domain`, 0,
      `${host} is an official ${official.name} domain. Still check the page itself before entering a PIN or password.`);
  } else if (isGovGh) {
    add("gov-gh-domain", "Ghana government domain", 0,
      `${host} sits under gov.gh, which is reserved for Ghana government services.`);
  }
  if (url.protocol === "https:" && !findings.some((f) => f.points >= 28)) {
    add("https", "Encrypted connection (https)", 0,
      "The destination uses https. That protects data in transit; it does not prove the site is honest.");
  }

  base.findings = findings;
  base.score = Math.min(100, findings.reduce((sum, f) => sum + f.points, 0));

  if (allowedBy) {
    base.override = "allowlist";
    base.findings = [
      finding("allowlisted", "On your allowlist", 0,
        `${allowedBy} is on the allowlist, so this destination passes. The findings below are kept for the record.`),
      ...findings,
    ];
    base.verdict = "allow";
    return sortFindings(base);
  }

  return finish(base, warnAt, blockAt);
}

function clampThreshold(value, fallback) {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(100, Math.max(1, Math.round(number)));
}

function safeDecode(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

function sortFindings(result) {
  result.findings = [...result.findings].sort((a, b) =>
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.points - a.points);
  return result;
}

function finish(result, warnAt, blockAt) {
  result.verdict = result.score >= blockAt ? "block"
    : result.score >= warnAt ? "warn" : "allow";
  return sortFindings(result);
}

/** Split pasted bulk input into candidate URLs, one per line or space. */
export function parseBulkInput(text) {
  return String(text ?? "")
    .split(/[\s,;]+/)
    .map((item) => item.trim().replace(/^["'<(]+|[">')]+$/g, ""))
    .filter(Boolean);
}

/** Analyse many URLs with the same policy. */
export function analyzeBulk(text, options = {}) {
  return parseBulkInput(text).map((url) => analyzeUrl(url, options));
}

function csvCell(value) {
  const text = String(value ?? "");
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/** CSV report for a list of analyzeUrl results. */
export function resultsToCsv(results) {
  const header = ["input", "normalized_url", "host", "score", "verdict", "override", "findings"];
  const rows = results.map((r) => [
    r.input,
    r.normalizedUrl || "",
    r.host || "",
    r.score,
    r.verdict,
    r.override || "",
    r.findings.filter((f) => f.points > 0).map((f) => f.title).join("; "),
  ].map(csvCell).join(","));
  return [header.join(","), ...rows].join("\n") + "\n";
}

export default analyzeUrl;

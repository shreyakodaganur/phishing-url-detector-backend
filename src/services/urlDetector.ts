import type { DetectionResult, UrlCheck } from "../types.js";

const suspiciousTlds = new Set([
  "xyz",
  "top",
  "click",
  "loan",
  "win",
  "gq",
  "ml",
  "cf",
  "tk",
]);

const shortenerHosts = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "buff.ly",
]);

const suspiciousWords = [
  "login",
  "verify",
  "secure",
  "account",
  "update",
  "confirm",
  "password",
  "bank",
];

function isIpv4(hostname: string): boolean {
  const parts = hostname.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
  );
}

function addCheck(
  checks: UrlCheck[],
  label: string,
  passed: boolean,
  detail: string,
): void {
  checks.push({ label, passed, detail });
}

export function detectPhishing(url: string): DetectionResult {
  const parsed = new URL(url);
  const hostname = parsed.hostname.toLowerCase();
  const fullUrl = parsed.href.toLowerCase();
  const checks: UrlCheck[] = [];
  let score = 0;

  const hasHttps = parsed.protocol === "https:";
  addCheck(checks, "HTTPS", hasHttps, hasHttps ? "Uses HTTPS." : "Uses HTTP.");
  if (!hasHttps) score += 15;

  const hostIsIp = isIpv4(hostname) || hostname.includes(":");
  addCheck(checks, "Domain", !hostIsIp, hostIsIp ? "Host is an IP address." : "Host is a domain.");
  if (hostIsIp) score += 25;

  const tld = hostname.split(".").at(-1) ?? "";
  const hasSuspiciousTld = suspiciousTlds.has(tld);
  addCheck(checks, "Top-level domain", !hasSuspiciousTld, hasSuspiciousTld ? `Uses .${tld}.` : `Uses .${tld}.`);
  if (hasSuspiciousTld) score += 15;

  const hasAtSymbol = fullUrl.includes("@");
  addCheck(checks, "Address syntax", !hasAtSymbol, hasAtSymbol ? "Contains an @ symbol." : "No @ symbol found.");
  if (hasAtSymbol) score += 20;

  const hasSuspiciousWord = suspiciousWords.some((word) => hostname.includes(word));
  addCheck(checks, "Security keywords", !hasSuspiciousWord, hasSuspiciousWord ? "Host contains a security-related keyword." : "No suspicious keyword found.");
  if (hasSuspiciousWord) score += 15;

  const isShortener = shortenerHosts.has(hostname);
  addCheck(checks, "Shortened URL", !isShortener, isShortener ? "Uses a known URL shortener." : "Does not use a known shortener.");
  if (isShortener) score += 15;

  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  const hasManyHyphens = hyphenCount > 2;
  addCheck(checks, "Hyphen count", !hasManyHyphens, `Host contains ${hyphenCount} hyphen(s).`);
  if (hasManyHyphens) score += 10;

  const subdomainCount = hostname.split(".").length - 2;
  const hasManySubdomains = subdomainCount > 2;
  addCheck(checks, "Subdomains", !hasManySubdomains, `Host has ${Math.max(subdomainCount, 0)} subdomain level(s).`);
  if (hasManySubdomains) score += 10;

  const hasEncodedCharacters = /%[0-9a-f]{2}/i.test(parsed.pathname + parsed.search);
  addCheck(checks, "Encoded characters", !hasEncodedCharacters, hasEncodedCharacters ? "URL contains percent-encoded characters." : "No encoded characters found.");
  if (hasEncodedCharacters) score += 10;

  const hasLongHost = hostname.length > 40;
  addCheck(checks, "Host length", !hasLongHost, `Host is ${hostname.length} characters long.`);
  if (hasLongHost) score += 10;

  const hasPunycode = hostname.includes("xn--");
  addCheck(checks, "International domain", !hasPunycode, hasPunycode ? "Host uses punycode." : "Host does not use punycode.");
  if (hasPunycode) score += 15;

  const reasons = checks
    .filter((check) => !check.passed)
    .map((check) => check.detail);

  const boundedScore = Math.min(score, 100);
  const risk =
    boundedScore >= 60
      ? "high-risk"
      : boundedScore >= 30
        ? "suspicious"
        : "safe";

  return {
    score: boundedScore,
    risk,
    reasons: reasons.length > 0 ? reasons : ["No strong phishing indicators were found."],
    checks,
  };
}

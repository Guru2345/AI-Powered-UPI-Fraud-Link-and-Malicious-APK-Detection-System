import dns from 'node:dns/promises';
import net from 'node:net';
import type { SecurityClassification, SecurityIssue, UrlTechnicalDetails, WebsitePermissionLeakReport } from '../src/types/security.ts';
import { runUrlMlEnsemble } from './mlScorer.ts';
import { fetchAndInspectUrlPermissions } from './permissionLeakAnalyzer.ts';

const TRUSTED_BRAND_DOMAINS: Record<string, string[]> = {
  PhonePe: ['phonepe.com'],
  Paytm: ['paytm.com', 'paytmbank.com', 'one97.com'],
  'Google Pay': ['pay.google.com', 'gpay.app.goo.gl', 'google.com'],
  BHIM: ['bhimupi.org.in', 'npci.org.in'],
  NPCI: ['npci.org.in'],
  SBI: ['onlinesbi.sbi', 'sbi.co.in', 'bank.sbi'],
  HDFC: ['hdfcbank.com', 'hdfcbank.net'],
  ICICI: ['icicibank.com'],
  Axis: ['axisbank.com'],
  Kotak: ['kotak.com', 'kotakbank.com'],
  Razorpay: ['razorpay.com'],
  AmazonPay: ['amazon.in', 'amazon.com'],
};

const BRAND_KEYWORDS: Array<{ brand: string; tokens: string[] }> = [
  { brand: 'PhonePe', tokens: ['phonepe', 'phonepay', 'ph0nepe', 'fonepe'] },
  { brand: 'Paytm', tokens: ['paytm', 'paytmmall', 'p4ytm', 'paytim'] },
  { brand: 'Google Pay', tokens: ['gpay', 'googlepay', 'g00glepay', 'tez'] },
  { brand: 'BHIM / NPCI', tokens: ['bhim', 'npci', 'bhimupi'] },
  { brand: 'SBI', tokens: ['onlinesbi', 'sbibank', 'sbi-kyc', 'sbionline', 'yonosbi'] },
  { brand: 'HDFC', tokens: ['hdfcbank', 'hdfc-kyc', 'hdfconline'] },
  { brand: 'ICICI', tokens: ['icicibank', 'icici-kyc', 'imobile'] },
  { brand: 'Axis Bank', tokens: ['axisbank', 'axis-kyc'] },
  { brand: 'Kotak Bank', tokens: ['kotak', 'kotak811'] },
];

const SHORTENER_HOSTS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'clk.sh', 't.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'click', 'loan',
  'work', 'party', 'zip', 'mov', 'monster', 'icu', 'cam', 'rest', 'bar',
]);

const PHISHING_KEYWORDS = [
  'kyc', 'verify', 'verification', 'suspended', 'blocked', 'unlock', 'reward',
  'cashback', 'refund', 'claim', 'lottery', 'prize', 'urgent', 'update-pan',
  'aadhaar', 'pan-update', 'account-update', 'bonus', 'free-money', 'otp',
  'login', 'signin', 'secure-pay', 'upi-verify', 'collect-reward',
];

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(Number.isNaN)) return true;
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrLoopbackIp(lower.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

async function isHostSafeForNetworkProbe(hostname: string): Promise<boolean> {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!clean || clean === 'localhost' || clean.endsWith('.local') || clean.endsWith('.internal')) {
    return false;
  }
  if (net.isIP(clean)) {
    return !isPrivateOrLoopbackIp(clean);
  }
  try {
    const resolved = await dns.lookup(clean, { all: true });
    if (resolved.length === 0) return false;
    return resolved.every((entry) => !isPrivateOrLoopbackIp(entry.address));
  } catch {
    return false;
  }
}

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const multiLevelTlds = new Set(['co.in', 'org.in', 'net.in', 'gov.in', 'ac.in', 'co.uk', 'com.au']);
  const lastTwo = parts.slice(-2).join('.');
  if (multiLevelTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

function detectImpersonation(hostname: string, fullUrlLower: string): { brand: string | null; reason: string | null } {
  const regDomain = getRegistrableDomain(hostname);

  for (const [brand, officialDomains] of Object.entries(TRUSTED_BRAND_DOMAINS)) {
    if (officialDomains.includes(regDomain)) {
      return { brand: null, reason: null };
    }
  }

  for (const entry of BRAND_KEYWORDS) {
    for (const token of entry.tokens) {
      if (hostname.includes(token)) {
        return {
          brand: entry.brand,
          reason: `Hostname contains "${token}" while not hosted on an official ${entry.brand} domain (${regDomain})`,
        };
      }
    }
  }

  const label = regDomain.split('.')[0] ?? '';
  if (label.length >= 4) {
    for (const [brand, officialDomains] of Object.entries(TRUSTED_BRAND_DOMAINS)) {
      for (const official of officialDomains) {
        const officialLabel = official.split('.')[0] ?? '';
        const dist = levenshtein(label, officialLabel);
        if (dist > 0 && dist <= 2) {
          return {
            brand,
            reason: `Domain label "${label}" closely mimics official ${brand} domain "${official}" (edit distance ${dist})`,
          };
        }
      }
    }
  }

  for (const entry of BRAND_KEYWORDS) {
    for (const token of entry.tokens) {
      if (fullUrlLower.includes(token) && !Object.values(TRUSTED_BRAND_DOMAINS).flat().includes(regDomain)) {
        return {
          brand: entry.brand,
          reason: `URL path or query references ${entry.brand} ("${token}") on unverified domain "${regDomain}"`,
        };
      }
    }
  }

  return { brand: null, reason: null };
}

async function traceRedirectsSafely(initialUrl: URL): Promise<{ chain: string[]; unavailableNote: string | null }> {
  const chain: string[] = [initialUrl.toString()];
  let current = initialUrl;

  for (let hop = 0; hop < 4; hop++) {
    const safe = await isHostSafeForNetworkProbe(current.hostname);
    if (!safe) {
      return {
        chain,
        unavailableNote: hop === 0 ? 'Live redirect probe skipped (destination is non-routable, private, or unresolvable)' : null,
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2800);
    try {
      const res = await fetch(current.toString(), {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'UPI-APK-Security-Analyzer/1.0 (Passive-Header-Check)' },
      });
      clearTimeout(timer);

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) break;
        const nextUrl = new URL(loc, current);
        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') break;
        chain.push(nextUrl.toString());
        current = nextUrl;
      } else {
        break;
      }
    } catch {
      clearTimeout(timer);
      return {
        chain,
        unavailableNote: hop === 0 ? 'Live redirect/HTTP header check timed out or host unreachable' : null,
      };
    }
  }

  return { chain, unavailableNote: null };
}

async function fetchDomainAgeRdap(hostname: string): Promise<{ ageDays: number | null; createdAt: string | null; note: string | null }> {
  if (net.isIP(hostname.replace(/^\[|\]$/g, ''))) {
    return { ageDays: null, createdAt: null, note: 'Domain age check N/A for raw IP host' };
  }
  const regDomain = getRegistrableDomain(hostname);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2600);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(regDomain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json' },
    });
    clearTimeout(timer);
    if (!res.ok) {
      return { ageDays: null, createdAt: null, note: `RDAP domain age lookup returned HTTP ${res.status}` };
    }
    const data = (await res.json()) as { events?: Array<{ eventAction?: string; eventDate?: string }> };
    const regEvent = data.events?.find((e) => e.eventAction === 'registration' || e.eventAction === 'registered');
    if (!regEvent?.eventDate) {
      return { ageDays: null, createdAt: null, note: 'RDAP record did not expose registration timestamp' };
    }
    const createdMs = Date.parse(regEvent.eventDate);
    if (Number.isNaN(createdMs)) {
      return { ageDays: null, createdAt: null, note: 'RDAP registration date could not be parsed' };
    }
    const ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86_400_000));
    return { ageDays, createdAt: new Date(createdMs).toISOString().slice(0, 10), note: null };
  } catch {
    clearTimeout(timer);
    return { ageDays: null, createdAt: null, note: 'RDAP domain age check unavailable (network timeout or registry limit)' };
  }
}

async function checkGoogleSafeBrowsing(urlStr: string): Promise<{ flagged: boolean; status: string; unavailableNote: string | null }> {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return {
      flagged: false,
      status: 'Not configured',
      unavailableNote: 'Google Safe Browsing API key is not configured on the server',
    };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        client: { clientId: 'upi-apk-security-system', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url: urlStr }],
        },
      }),
    });
    clearTimeout(timer);
    if (!res.ok) {
      return { flagged: false, status: `API HTTP ${res.status}`, unavailableNote: `Google Safe Browsing API error (HTTP ${res.status})` };
    }
    const body = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    if (body.matches && body.matches.length > 0) {
      const types = body.matches.map((m) => m.threatType).filter(Boolean).join(', ');
      return { flagged: true, status: `Flagged (${types})`, unavailableNote: null };
    }
    return { flagged: false, status: 'No matches found', unavailableNote: null };
  } catch {
    clearTimeout(timer);
    return { flagged: false, status: 'Lookup failed', unavailableNote: 'Google Safe Browsing API request failed or timed out' };
  }
}

async function checkVirusTotalUrl(urlStr: string): Promise<{ flagged: boolean; maliciousCount: number; status: string; unavailableNote: string | null }> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      flagged: false,
      maliciousCount: 0,
      status: 'Not configured',
      unavailableNote: 'VirusTotal API key is not configured on the server',
    };
  }
  const urlId = Buffer.from(urlStr).toString('base64url');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.status === 404) {
      return { flagged: false, maliciousCount: 0, status: 'No prior VirusTotal report', unavailableNote: null };
    }
    if (!res.ok) {
      return { flagged: false, maliciousCount: 0, status: `API HTTP ${res.status}`, unavailableNote: `VirusTotal URL lookup error (HTTP ${res.status})` };
    }
    const json = (await res.json()) as { data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } } };
    const stats = json.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;
    return {
      flagged: malicious > 0 || suspicious > 1,
      maliciousCount: malicious,
      status: `${malicious} malicious, ${suspicious} suspicious engines`,
      unavailableNote: null,
    };
  } catch {
    clearTimeout(timer);
    return { flagged: false, maliciousCount: 0, status: 'Lookup failed', unavailableNote: 'VirusTotal API request failed or timed out' };
  }
}

export interface UrlAnalysisOutput {
  normalizedTarget: string;
  classification: SecurityClassification;
  riskScore: number;
  detectedIssues: SecurityIssue[];
  suspiciousIndicators: string[];
  unavailableChecks: string[];
  mlBreakdown: ReturnType<typeof runUrlMlEnsemble>;
  technicalDetails: UrlTechnicalDetails;
}

export async function analyzeUrl(
  rawInput: string,
  options?: { skipNetworkProbes?: boolean; permissionLeakOverride?: WebsitePermissionLeakReport },
): Promise<UrlAnalysisOutput> {
  let candidate = rawInput.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid URL syntax. Provide a valid http:// or https:// web address.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL scheme "${parsed.protocol}". Only http:// and https:// URLs can be analyzed.`);
  }

  const hostname = parsed.hostname.toLowerCase();
  const fullUrlLower = parsed.toString().toLowerCase();
  const tld = hostname.includes('.') ? hostname.split('.').pop() ?? '' : '';
  const isHttps = parsed.protocol === 'https:';
  const isIpAddress = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
  const hasAtSymbol = parsed.username.length > 0 || parsed.password.length > 0;
  const hasPunycode = hostname.includes('xn--') || /[^\x00-\x7F]/.test(hostname);
  const isShortener = SHORTENER_HOSTS.has(hostname) || SHORTENER_HOSTS.has(getRegistrableDomain(hostname));
  const suspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const subdomainDepth = Math.max(0, hostname.split('.').length - 2);

  const keywordMatches = PHISHING_KEYWORDS.filter((kw) => fullUrlLower.includes(kw));
  const isApkDownload = /\.apk(\?|$|#)/i.test(parsed.pathname + parsed.search) || fullUrlLower.includes('download-apk') || fullUrlLower.includes('install-app');

  const impersonation = detectImpersonation(hostname, fullUrlLower);

  const unavailableChecks: string[] = [];
  let redirectChain = [parsed.toString()];
  let domainAgeDays: number | null = null;
  let domainCreatedAt: string | null = null;
  let safeBrowsing = { flagged: false, status: 'Skipped', unavailableNote: null as string | null };
  let virusTotal = { flagged: false, maliciousCount: 0, status: 'Skipped', unavailableNote: null as string | null };
  let permissionLeakAnalysis: WebsitePermissionLeakReport | undefined = options?.permissionLeakOverride;

  if (!options?.skipNetworkProbes) {
    const [redirectRes, rdapRes, gsbRes, vtRes, permRes] = await Promise.all([
      traceRedirectsSafely(parsed),
      fetchDomainAgeRdap(hostname),
      checkGoogleSafeBrowsing(parsed.toString()),
      checkVirusTotalUrl(parsed.toString()),
      permissionLeakAnalysis ? Promise.resolve(null) : fetchAndInspectUrlPermissions(parsed.toString()),
    ]);

    redirectChain = redirectRes.chain;
    if (redirectRes.unavailableNote) unavailableChecks.push(redirectRes.unavailableNote);

    domainAgeDays = rdapRes.ageDays;
    domainCreatedAt = rdapRes.createdAt;
    if (rdapRes.note) unavailableChecks.push(rdapRes.note);

    safeBrowsing = gsbRes;
    if (gsbRes.unavailableNote) unavailableChecks.push(gsbRes.unavailableNote);

    virusTotal = vtRes;
    if (vtRes.unavailableNote) unavailableChecks.push(vtRes.unavailableNote);

    if (permRes) {
      permissionLeakAnalysis = permRes.report;
      if (permRes.unavailableNote) unavailableChecks.push(permRes.unavailableNote);
    }
  }

  const finalDestination = redirectChain[redirectChain.length - 1] ?? parsed.toString();
  let finalImpersonation = impersonation;
  if (finalDestination !== parsed.toString()) {
    try {
      const destUrl = new URL(finalDestination);
      const destImp = detectImpersonation(destUrl.hostname.toLowerCase(), finalDestination.toLowerCase());
      if (destImp.brand && !finalImpersonation.brand) {
        finalImpersonation = destImp;
      }
    } catch {
      // ignore invalid redirect destination
    }
  }

  const youngDomain = domainAgeDays !== null && domainAgeDays < 90 ? 1 : 0;
  const threatIntelFlagged = safeBrowsing.flagged || virusTotal.flagged ? 1 : 0;

  const mlBreakdown = runUrlMlEnsemble({
    nonHttps: isHttps ? 0 : 1,
    urlLengthNormalized: Math.min(parsed.toString().length / 160, 1),
    subdomainDepth,
    hasIpHost: isIpAddress ? 1 : 0,
    hasAtSymbol: hasAtSymbol ? 1 : 0,
    hasPunycode: hasPunycode ? 1 : 0,
    suspiciousTld: suspiciousTld ? 1 : 0,
    isShortener: isShortener ? 1 : 0,
    brandImpersonation: finalImpersonation.brand ? 1 : 0,
    phishingKeywordHits: keywordMatches.length,
    apkDownloadPattern: isApkDownload ? 1 : 0,
    redirectHops: Math.max(0, redirectChain.length - 1),
    youngDomain,
    threatIntelFlagged,
  });

  const detectedIssues: SecurityIssue[] = [];
  const suspiciousIndicators: string[] = [];

  if (safeBrowsing.flagged) {
    detectedIssues.push({
      id: 'gsb-match',
      severity: 'critical',
      title: 'Flagged by Google Safe Browsing',
      detail: `Threat intelligence matched: ${safeBrowsing.status}`,
      source: 'Google Safe Browsing API',
    });
    suspiciousIndicators.push(`Google Safe Browsing flagged (${safeBrowsing.status})`);
  }

  if (virusTotal.flagged) {
    detectedIssues.push({
      id: 'vt-match',
      severity: 'critical',
      title: 'Flagged by VirusTotal Security Engines',
      detail: `${virusTotal.status}`,
      source: 'VirusTotal API',
    });
    suspiciousIndicators.push(`VirusTotal flagged (${virusTotal.status})`);
  }

  if (finalImpersonation.brand) {
    detectedIssues.push({
      id: 'brand-impersonation',
      severity: 'high',
      title: `Suspected ${finalImpersonation.brand} Impersonation`,
      detail: finalImpersonation.reason ?? `Domain appears to mimic ${finalImpersonation.brand}.`,
      source: 'Domain & Brand Heuristic Engine',
    });
    suspiciousIndicators.push(`Brand impersonation targeting ${finalImpersonation.brand}`);
  }

  if (isApkDownload) {
    detectedIssues.push({
      id: 'apk-sideload-link',
      severity: 'high',
      title: 'Direct Android APK Sideload Distribution',
      detail: 'URL points to or advertises an APK installer outside official Play Store channels.',
      source: 'URL Path Analyzer',
    });
    suspiciousIndicators.push('Direct APK download pattern');
  }

  if (!isHttps) {
    detectedIssues.push({
      id: 'insecure-http',
      severity: 'medium',
      title: 'Unencrypted HTTP Connection',
      detail: 'Link uses plain HTTP instead of HTTPS, exposing credentials and payment inputs to interception.',
      source: 'Transport Security Check',
    });
    suspiciousIndicators.push('Missing HTTPS/TLS encryption');
  }

  if (isIpAddress) {
    detectedIssues.push({
      id: 'raw-ip-host',
      severity: 'high',
      title: 'Raw IP Address Hostname',
      detail: `Host "${hostname}" uses a numeric IP instead of a verified domain name.`,
      source: 'URL Structure Analyzer',
    });
    suspiciousIndicators.push('Raw IP hostname');
  }

  if (hasAtSymbol) {
    detectedIssues.push({
      id: 'at-userinfo-obfuscation',
      severity: 'high',
      title: 'URL Userinfo (@) Obfuscation',
      detail: 'Contains "@" credentials prefix designed to disguise the actual destination host.',
      source: 'URL Structure Analyzer',
    });
    suspiciousIndicators.push('Embedded "@" authority obfuscation');
  }

  if (hasPunycode) {
    detectedIssues.push({
      id: 'idn-homograph',
      severity: 'high',
      title: 'IDN / Punycode Homograph Risk',
      detail: 'Hostname contains punycode ("xn--") or non-ASCII characters that may spoof trusted letters.',
      source: 'URL Structure Analyzer',
    });
    suspiciousIndicators.push('Punycode / non-ASCII hostname characters');
  }

  if (suspiciousTld) {
    detectedIssues.push({
      id: 'suspicious-tld',
      severity: 'medium',
      title: `High-Abuse Top-Level Domain (.${tld})`,
      detail: `The ".${tld}" TLD is frequently abused in phishing and fake payment campaigns.`,
      source: 'Domain Reputation Analyzer',
    });
    suspiciousIndicators.push(`High-abuse TLD (.${tld})`);
  }

  if (isShortener) {
    detectedIssues.push({
      id: 'url-shortener',
      severity: 'medium',
      title: 'Shortened URL Masks True Destination',
      detail: `Host "${hostname}" is a link shortener${redirectChain.length > 1 ? ` resolving to ${finalDestination}` : ''}.`,
      source: 'Redirect Analyzer',
    });
    suspiciousIndicators.push(`Shortened URL (${hostname})`);
  }

  if (keywordMatches.length > 0) {
    detectedIssues.push({
      id: 'phishing-keywords',
      severity: keywordMatches.length >= 2 ? 'high' : 'medium',
      title: 'Financial Lure / Urgency Keywords Detected',
      detail: `Matched keywords commonly used in UPI & KYC scams: ${keywordMatches.join(', ')}.`,
      source: 'Lexical Threat Classifier',
    });
    suspiciousIndicators.push(`Phishing keywords: ${keywordMatches.join(', ')}`);
  }

  if (youngDomain) {
    detectedIssues.push({
      id: 'young-domain',
      severity: 'medium',
      title: 'Recently Registered Domain',
      detail: `Domain was registered ${domainAgeDays} days ago (${domainCreatedAt}), a common trait of disposable scam sites.`,
      source: 'RDAP Registration Check',
    });
    suspiciousIndicators.push(`New domain (${domainAgeDays} days old)`);
  }

  if (redirectChain.length > 2) {
    suspiciousIndicators.push(`Multi-hop redirect chain (${redirectChain.length - 1} redirects)`);
  }

  const activeDataLeaks =
    permissionLeakAnalysis?.exposedDataTypes.filter((item) => item.status === 'DETECTED') ?? [];

  if (activeDataLeaks.length > 0) {
    const highRiskLeaks = activeDataLeaks.filter((d) => d.riskLevel === 'critical' || d.riskLevel === 'high');
    const typesLabel = activeDataLeaks.map((d) => d.dataType).join(', ');
    detectedIssues.push({
      id: 'website-permission-data-leak',
      severity: highRiskLeaks.length >= 2 || (permissionLeakAnalysis?.exfiltrationEndpoints.length ?? 0) > 0 ? 'critical' : 'high',
      title: `Website Requests Sensitive Device Data (${activeDataLeaks.length} vector${activeDataLeaks.length === 1 ? '' : 's'})`,
      detail: `Page markup/scripts attempt to access: ${typesLabel}.${
        permissionLeakAnalysis && permissionLeakAnalysis.exfiltrationEndpoints.length > 0
          ? ` Outbound upload targets: ${permissionLeakAnalysis.exfiltrationEndpoints.slice(0, 2).join(', ')}.`
          : ''
      }`,
      source: 'Web Permission & Data-Leak Inspector',
    });
    for (const leak of activeDataLeaks) {
      suspiciousIndicators.push(`Page probes ${leak.dataType}: ${leak.detectedSignals[0] ?? 'API detected'}`);
    }
  }

  let riskScore = mlBreakdown.ensembleScore;
  if (threatIntelFlagged) riskScore = Math.max(riskScore, 92);
  if (finalImpersonation.brand && (!isHttps || suspiciousTld || keywordMatches.length > 0 || isApkDownload)) {
    riskScore = Math.max(riskScore, 84);
  }
  if (activeDataLeaks.length >= 3 || (activeDataLeaks.length >= 1 && (permissionLeakAnalysis?.exfiltrationEndpoints.length ?? 0) > 0)) {
    riskScore = Math.max(riskScore, 86);
  } else if (activeDataLeaks.length >= 1) {
    riskScore = Math.max(riskScore, 55);
  }
  if (detectedIssues.length === 0) {
    riskScore = Math.min(riskScore, 14);
  }
  riskScore = Math.min(100, Math.max(0, riskScore));

  let classification: SecurityClassification = 'SAFE';
  if (riskScore >= 70) {
    classification = 'MALICIOUS';
  } else if (riskScore >= 32 || detectedIssues.length >= 2) {
    classification = 'SUSPICIOUS';
  }

  return {
    normalizedTarget: parsed.toString(),
    classification,
    riskScore,
    detectedIssues,
    suspiciousIndicators,
    unavailableChecks,
    mlBreakdown,
    technicalDetails: {
      parsedUrl: parsed.toString(),
      scheme: parsed.protocol.replace(':', ''),
      hostname,
      tld,
      isHttps,
      isIpAddress,
      isShortener,
      hasPunycode,
      redirectChain,
      finalDestination,
      impersonatedBrand: finalImpersonation.brand,
      domainAgeDays,
      domainCreatedAt,
      safeBrowsingStatus: safeBrowsing.status,
      virusTotalStatus: virusTotal.status,
      permissionLeakAnalysis,
    },
  };
}

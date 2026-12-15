import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
import type { ApkTechnicalDetails, SecurityClassification, SecurityIssue } from '../src/types/security.ts';
import { parseAndroidManifest } from './axmlParser.ts';
import { runApkMlEnsemble } from './mlScorer.ts';

const DANGEROUS_PERMISSIONS = new Set([
  'android.permission.READ_SMS',
  'android.permission.RECEIVE_SMS',
  'android.permission.SEND_SMS',
  'android.permission.READ_CONTACTS',
  'android.permission.READ_CALL_LOG',
  'android.permission.PROCESS_OUTGOING_CALLS',
  'android.permission.RECORD_AUDIO',
  'android.permission.CAMERA',
  'android.permission.ACCESS_FINE_LOCATION',
  'android.permission.ACCESS_BACKGROUND_LOCATION',
  'android.permission.SYSTEM_ALERT_WINDOW',
  'android.permission.REQUEST_INSTALL_PACKAGES',
  'android.permission.BIND_ACCESSIBILITY_SERVICE',
  'android.permission.QUERY_ALL_PACKAGES',
  'android.permission.READ_PHONE_STATE',
  'android.permission.RECEIVE_BOOT_COMPLETED',
  'android.permission.WRITE_EXTERNAL_STORAGE',
]);

const SUSPICIOUS_DEX_SIGNATURES: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /SmsManager/i, label: 'SmsManager API (programmatic SMS read/send)' },
  { pattern: /DexClassLoader|PathClassLoader/i, label: 'Dynamic DexClassLoader (runtime payload loading)' },
  { pattern: /Runtime\.getRuntime\(\)\.exec|\/system\/bin\/sh/i, label: 'Shell command execution reference' },
  { pattern: /api\.telegram\.org\/bot/i, label: 'Telegram Bot API endpoint (common malware exfiltration channel)' },
  { pattern: /AccessibilityService|onAccessibilityEvent|performGlobalAction/i, label: 'Accessibility automation / gesture injection API' },
  { pattern: /TelephonyManager|getDeviceId|getSubscriberId/i, label: 'TelephonyManager device identifier harvesting' },
  { pattern: /PackageInstaller|ACTION_INSTALL_PACKAGE/i, label: 'Programmatic package installation API' },
];

const FINANCE_IMPERSONATION_TOKENS = [
  'phonepe', 'paytm', 'gpay', 'googlepay', 'bhim', 'npci', 'sbi', 'hdfc',
  'icici', 'axis', 'kotak', 'kyc', 'reward', 'refund', 'cashback', 'aadhaar',
];

async function checkVirusTotalFileHash(sha256: string): Promise<{ flagged: boolean; status: string; unavailableNote: string | null }> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      flagged: false,
      status: 'Not configured',
      unavailableNote: 'VirusTotal API key is not configured on the server',
    };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.status === 404) {
      return { flagged: false, status: 'Hash unknown to VirusTotal', unavailableNote: null };
    }
    if (!res.ok) {
      return { flagged: false, status: `API HTTP ${res.status}`, unavailableNote: `VirusTotal hash lookup error (HTTP ${res.status})` };
    }
    const json = (await res.json()) as { data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } } };
    const stats = json.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;
    return {
      flagged: malicious > 0 || suspicious > 1,
      status: `${malicious} malicious, ${suspicious} suspicious engines`,
      unavailableNote: null,
    };
  } catch {
    clearTimeout(timer);
    return { flagged: false, status: 'Lookup failed', unavailableNote: 'VirusTotal API request failed or timed out' };
  }
}

export interface ApkAnalysisOutput {
  normalizedTarget: string;
  classification: SecurityClassification;
  riskScore: number;
  detectedIssues: SecurityIssue[];
  suspiciousIndicators: string[];
  unavailableChecks: string[];
  mlBreakdown: ReturnType<typeof runApkMlEnsemble>;
  technicalDetails: ApkTechnicalDetails;
  sha256: string;
}

export async function analyzeApkBuffer(
  fileBuffer: Buffer,
  fileName: string,
  retentionStatus: string,
): Promise<ApkAnalysisOutput> {
  if (fileBuffer.length < 22 || fileBuffer[0] !== 0x50 || fileBuffer[1] !== 0x4b) {
    throw new Error('Uploaded file is not a valid ZIP/APK archive (missing PK header).');
  }

  const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');
  const md5 = crypto.createHash('md5').update(fileBuffer).digest('hex');

  let zip: AdmZip;
  try {
    zip = new AdmZip(fileBuffer);
  } catch {
    throw new Error('Corrupted or unreadable APK archive.');
  }

  const entries = zip.getEntries();
  const manifestEntry = entries.find((e) => e.entryName === 'AndroidManifest.xml');
  if (!manifestEntry) {
    throw new Error('Archive does not contain AndroidManifest.xml and is not a valid Android APK.');
  }

  const manifest = parseAndroidManifest(manifestEntry.getData());

  const signatureEntries = entries.filter((e) => /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(e.entryName));
  const hasV2SigBlock = fileBuffer.includes(Buffer.from('APK Sig Block 42', 'utf8'));
  const hasSignature = signatureEntries.length > 0 || hasV2SigBlock;
  const signatureFiles = [
    ...signatureEntries.map((e) => e.entryName),
    ...(hasV2SigBlock ? ['APK Signature Scheme v2/v3 Block'] : []),
  ];

  const dexEntries = entries.filter((e) => /^classes\d*\.dex$/i.test(e.entryName));
  const suspiciousCodeIndicators: string[] = [];
  const embeddedUrlsSet = new Set<string>();

  for (const dex of dexEntries.slice(0, 6)) {
    const raw = dex.getData();
    const slice = raw.subarray(0, Math.min(raw.length, 4_000_000)).toString('latin1');
    for (const sig of SUSPICIOUS_DEX_SIGNATURES) {
      if (sig.pattern.test(slice) && !suspiciousCodeIndicators.includes(sig.label)) {
        suspiciousCodeIndicators.push(sig.label);
      }
    }
    const urlMatches = slice.match(/https?:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=-]{6,120}/g) ?? [];
    for (const u of urlMatches) {
      if (!u.includes('schemas.android.com') && !u.includes('www.w3.org') && embeddedUrlsSet.size < 15) {
        embeddedUrlsSet.add(u);
      }
    }
  }

  const embeddedUrls = Array.from(embeddedUrlsSet);
  const suspiciousEmbeddedUrls = embeddedUrls.filter(
    (u) => u.startsWith('http://') || /telegram|kyc|reward|refund|apk|ngrok|workers\.dev|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i.test(u),
  );

  const permSet = new Set(manifest.permissions);
  const dangerousPermissions = manifest.permissions.filter((p) => DANGEROUS_PERMISSIONS.has(p));
  const permissionCombinations: string[] = [];

  const hasInternet = permSet.has('android.permission.INTERNET');
  const hasSmsReadOrReceive = permSet.has('android.permission.RECEIVE_SMS') || permSet.has('android.permission.READ_SMS');
  const hasOverlay = permSet.has('android.permission.SYSTEM_ALERT_WINDOW');
  const hasAccessibility = manifest.hasAccessibilityService || permSet.has('android.permission.BIND_ACCESSIBILITY_SERVICE');
  const hasInstallPkgs = permSet.has('android.permission.REQUEST_INSTALL_PACKAGES');
  const hasBoot = permSet.has('android.permission.RECEIVE_BOOT_COMPLETED');

  const otpSmsExfilCombo = hasSmsReadOrReceive && hasInternet ? 1 : 0;
  if (otpSmsExfilCombo) {
    permissionCombinations.push('SMS Interception + Network Exfiltration (RECEIVE_SMS/READ_SMS + INTERNET)');
  }

  const accessibilityOverlayCombo = hasAccessibility && (hasOverlay || hasInternet) ? 1 : 0;
  if (accessibilityOverlayCombo) {
    permissionCombinations.push('Accessibility Abuse / Screen Overlay (BIND_ACCESSIBILITY_SERVICE + SYSTEM_ALERT_WINDOW)');
  }

  const silentInstallerCombo = hasInstallPkgs && (hasBoot || hasInternet) ? 1 : 0;
  if (silentInstallerCombo) {
    permissionCombinations.push('Dropper Persistence (REQUEST_INSTALL_PACKAGES + RECEIVE_BOOT_COMPLETED)');
  }

  const pkgLower = (manifest.packageName ?? fileName).toLowerCase();
  const matchedBrandTokens = FINANCE_IMPERSONATION_TOKENS.filter((tok) => pkgLower.includes(tok));
  const officialPackageAllowlist = new Set(['com.phonepe.app', 'com.google.android.apps.nbu.paisa.user', 'net.one97.paytm', 'in.org.npci.upiapp']);
  const impersonatedFinancePackage =
    matchedBrandTokens.length > 0 && manifest.packageName && !officialPackageAllowlist.has(manifest.packageName) ? 1 : 0;

  const vtCheck = await checkVirusTotalFileHash(sha256);
  const unavailableChecks: string[] = [];
  if (vtCheck.unavailableNote) unavailableChecks.push(vtCheck.unavailableNote);

  const mlBreakdown = runApkMlEnsemble({
    otpSmsExfilCombo,
    accessibilityOverlayCombo,
    silentInstallerCombo,
    dangerousPermissionRatio: manifest.permissions.length > 0 ? Math.min(dangerousPermissions.length / 8, 1) : 0,
    missingDigitalSignature: hasSignature ? 0 : 1,
    debuggableFlag: manifest.isDebuggable ? 1 : 0,
    cleartextAllowed: manifest.allowsCleartextTraffic ? 1 : 0,
    suspiciousDexApiCount: suspiciousCodeIndicators.length,
    embeddedSuspiciousUrlCount: suspiciousEmbeddedUrls.length,
    impersonatedFinancePackage,
    virusTotalFlagged: vtCheck.flagged ? 1 : 0,
  });

  const detectedIssues: SecurityIssue[] = [];
  const suspiciousIndicators: string[] = [];

  if (vtCheck.flagged) {
    detectedIssues.push({
      id: 'apk-vt-malware',
      severity: 'critical',
      title: 'Known Malware Signature Detected (VirusTotal)',
      detail: `SHA-256 hash flagged by VirusTotal: ${vtCheck.status}.`,
      source: 'VirusTotal File Hash Intelligence',
    });
    suspiciousIndicators.push(`VirusTotal flagged SHA-256 (${vtCheck.status})`);
  }

  if (otpSmsExfilCombo) {
    detectedIssues.push({
      id: 'apk-otp-theft',
      severity: 'critical',
      title: 'High-Risk Banking OTP Theft Permission Combination',
      detail: 'App requests SMS reading/receiving alongside full Internet access, enabling silent interception of banking and UPI OTPs.',
      source: 'Manifest Permission Graph',
    });
    suspiciousIndicators.push('SMS access + Internet exfiltration combination');
  }

  if (accessibilityOverlayCombo) {
    detectedIssues.push({
      id: 'apk-accessibility-overlay',
      severity: 'critical',
      title: 'Accessibility Service & Overlay Abuse Risk',
      detail: 'App declares Accessibility Service privileges paired with overlay/network access—a primary pattern in Android banking trojans.',
      source: 'Manifest Component Analyzer',
    });
    suspiciousIndicators.push('AccessibilityService + Overlay capability');
  }

  if (silentInstallerCombo) {
    detectedIssues.push({
      id: 'apk-dropper-combo',
      severity: 'high',
      title: 'Secondary App Dropper & Boot Persistence',
      detail: 'Requests permission to install additional APKs alongside boot-completion receivers.',
      source: 'Manifest Permission Graph',
    });
    suspiciousIndicators.push('REQUEST_INSTALL_PACKAGES + boot persistence');
  }

  if (impersonatedFinancePackage) {
    detectedIssues.push({
      id: 'apk-finance-impersonation',
      severity: 'high',
      title: 'Suspicious Financial / KYC Package Name',
      detail: `Package "${manifest.packageName}" contains financial keywords (${matchedBrandTokens.join(', ')}) outside verified official app IDs.`,
      source: 'Package Identity Analyzer',
    });
    suspiciousIndicators.push(`Package mimics financial brand (${manifest.packageName})`);
  }

  if (!hasSignature) {
    detectedIssues.push({
      id: 'apk-unsigned',
      severity: 'high',
      title: 'Missing Valid APK Digital Signature',
      detail: 'No signing certificate (.RSA/.DSA/.EC) or v2/v3 signing block found; package integrity and publisher identity cannot be verified.',
      source: 'APK Signature Inspector',
    });
    suspiciousIndicators.push('Unsigned APK archive');
  }

  if (suspiciousCodeIndicators.length > 0) {
    detectedIssues.push({
      id: 'apk-dex-apis',
      severity: suspiciousCodeIndicators.length >= 2 ? 'high' : 'medium',
      title: 'Suspicious Bytecode API References in DEX',
      detail: suspiciousCodeIndicators.join('; '),
      source: 'Static DEX String Scanner',
    });
    suspiciousIndicators.push(...suspiciousCodeIndicators);
  }

  if (suspiciousEmbeddedUrls.length > 0) {
    detectedIssues.push({
      id: 'apk-embedded-urls',
      severity: 'medium',
      title: 'Suspicious or Cleartext Endpoints in Bytecode',
      detail: `Detected ${suspiciousEmbeddedUrls.length} cleartext or suspicious URL(s): ${suspiciousEmbeddedUrls.slice(0, 3).join(', ')}`,
      source: 'Static DEX URL Extractor',
    });
    suspiciousIndicators.push(`Embedded suspicious URLs (${suspiciousEmbeddedUrls.length})`);
  }

  if (manifest.isDebuggable) {
    suspiciousIndicators.push('android:debuggable="true" enabled');
  }
  if (manifest.allowsCleartextTraffic) {
    suspiciousIndicators.push('android:usesCleartextTraffic="true" enabled');
  }

  let riskScore = mlBreakdown.ensembleScore;
  if (vtCheck.flagged) riskScore = Math.max(riskScore, 95);
  if (otpSmsExfilCombo && accessibilityOverlayCombo) riskScore = Math.max(riskScore, 92);
  else if (otpSmsExfilCombo || accessibilityOverlayCombo) riskScore = Math.max(riskScore, 78);
  if (detectedIssues.length === 0) riskScore = Math.min(riskScore, 14);
  riskScore = Math.min(100, Math.max(0, riskScore));

  let classification: SecurityClassification = 'SAFE';
  if (riskScore >= 70) classification = 'MALICIOUS';
  else if (riskScore >= 30 || detectedIssues.length >= 2) classification = 'SUSPICIOUS';

  return {
    normalizedTarget: manifest.packageName ? `${manifest.packageName} (${fileName})` : fileName,
    classification,
    riskScore,
    detectedIssues,
    suspiciousIndicators: Array.from(new Set(suspiciousIndicators)),
    unavailableChecks,
    mlBreakdown,
    sha256,
    technicalDetails: {
      fileName,
      fileSizeBytes: fileBuffer.length,
      sha256,
      md5,
      packageName: manifest.packageName,
      versionName: manifest.versionName,
      versionCode: manifest.versionCode,
      minSdkVersion: manifest.minSdkVersion,
      targetSdkVersion: manifest.targetSdkVersion,
      permissions: manifest.permissions,
      dangerousPermissions,
      permissionCombinations,
      activities: manifest.activities,
      services: manifest.services,
      receivers: manifest.receivers,
      hasAccessibilityService: hasAccessibility,
      hasSignature,
      signatureFiles,
      isDebuggable: manifest.isDebuggable,
      allowsCleartextTraffic: manifest.allowsCleartextTraffic,
      dexCount: dexEntries.length,
      suspiciousCodeIndicators,
      embeddedUrls,
      virusTotalStatus: vtCheck.status,
      retentionStatus,
    },
  };
}

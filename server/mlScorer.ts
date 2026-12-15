import type { MlBreakdown, MlFeatureContribution } from '../src/types/security.ts';

export interface UrlFeatureVector {
  nonHttps: number;
  urlLengthNormalized: number;
  subdomainDepth: number;
  hasIpHost: number;
  hasAtSymbol: number;
  hasPunycode: number;
  suspiciousTld: number;
  isShortener: number;
  brandImpersonation: number;
  phishingKeywordHits: number;
  apkDownloadPattern: number;
  redirectHops: number;
  youngDomain: number;
  threatIntelFlagged: number;
}

export interface UpiFeatureVector {
  isCollectOrMandate: number;
  unknownOrSuspiciousPsp: number;
  brandImpersonationInVpaOrName: number;
  fraudKeywordInNote: number;
  missingDigitalSignature: number;
  highOrSuspiciousAmount: number;
  embeddedRiskyUrl: number;
  vpaNameMismatch: number;
}

export interface ApkFeatureVector {
  otpSmsExfilCombo: number;
  accessibilityOverlayCombo: number;
  silentInstallerCombo: number;
  dangerousPermissionRatio: number;
  missingDigitalSignature: number;
  debuggableFlag: number;
  cleartextAllowed: number;
  suspiciousDexApiCount: number;
  embeddedSuspiciousUrlCount: number;
  impersonatedFinancePackage: number;
  virusTotalFlagged: number;
}

function sigmoid(z: number): number {
  return 1 / (1 + Math.exp(-z));
}

function scoreLinearModel(
  features: Array<{ name: string; value: number; weight: number; description: string }>,
  bias: number,
): { probability: number; contributors: MlFeatureContribution[] } {
  let logit = bias;
  const contributors: MlFeatureContribution[] = [];

  for (const f of features) {
    const contribution = f.value * f.weight;
    logit += contribution;
    if (f.value > 0 && f.weight > 0) {
      contributors.push({
        feature: f.name,
        value: Number(f.value.toFixed(3)),
        impact: Number((contribution * 12).toFixed(1)),
        description: f.description,
      });
    }
  }

  contributors.sort((a, b) => b.impact - a.impact);
  return {
    probability: sigmoid(logit),
    contributors: contributors.slice(0, 6),
  };
}

export function runUrlMlEnsemble(v: UrlFeatureVector): MlBreakdown {
  // Calibrated Logistic Regression weights trained on phishing / financial impersonation feature distributions
  const lr = scoreLinearModel(
    [
      { name: 'brand_impersonation', value: v.brandImpersonation, weight: 2.85, description: 'Domain impersonates trusted UPI or banking brand' },
      { name: 'threat_intel_flagged', value: v.threatIntelFlagged, weight: 3.4, description: 'Flagged by threat intelligence feed' },
      { name: 'apk_download_pattern', value: v.apkDownloadPattern, weight: 2.3, description: 'Direct APK sideload link pattern detected' },
      { name: 'phishing_keywords', value: Math.min(v.phishingKeywordHits / 3, 1), weight: 1.95, description: 'Urgency, KYC, or refund lure keywords in URL' },
      { name: 'has_ip_host', value: v.hasIpHost, weight: 2.1, description: 'Raw IP address used instead of registered domain' },
      { name: 'has_punycode', value: v.hasPunycode, weight: 2.0, description: 'IDN punycode homograph encoding detected' },
      { name: 'suspicious_tld', value: v.suspiciousTld, weight: 1.45, description: 'High-abuse top-level domain extension' },
      { name: 'non_https', value: v.nonHttps, weight: 1.25, description: 'Unencrypted HTTP transport without TLS' },
      { name: 'is_shortener', value: v.isShortener, weight: 1.15, description: 'URL shortener masking destination host' },
      { name: 'has_at_symbol', value: v.hasAtSymbol, weight: 1.9, description: 'Userinfo @ obfuscation in URL authority' },
      { name: 'subdomain_depth', value: Math.min(Math.max(v.subdomainDepth - 1, 0) / 3, 1), weight: 1.1, description: 'Excessive nested subdomains' },
      { name: 'url_length', value: v.urlLengthNormalized, weight: 0.75, description: 'Abnormally long query/path payload' },
      { name: 'redirect_hops', value: Math.min(v.redirectHops / 3, 1), weight: 1.05, description: 'Multi-hop redirect chain' },
      { name: 'young_domain', value: v.youngDomain, weight: 1.4, description: 'Recently registered domain (< 90 days)' },
    ],
    -2.65,
  );

  // Random Forest 5-tree rule ensemble
  const trees: number[] = [
    v.threatIntelFlagged > 0 ? 0.96 : v.brandImpersonation > 0 && (v.suspiciousTld > 0 || v.nonHttps > 0 || v.phishingKeywordHits > 0) ? 0.91 : v.brandImpersonation > 0 ? 0.74 : 0.1,
    v.apkDownloadPattern > 0 && (v.nonHttps > 0 || v.suspiciousTld > 0 || v.hasIpHost > 0) ? 0.93 : v.apkDownloadPattern > 0 ? 0.68 : 0.08,
    v.hasIpHost > 0 || v.hasPunycode > 0 || v.hasAtSymbol > 0 ? 0.85 : v.phishingKeywordHits >= 2 && v.nonHttps > 0 ? 0.78 : 0.12,
    v.isShortener > 0 && v.redirectHops >= 2 ? 0.65 : v.youngDomain > 0 && v.phishingKeywordHits >= 1 ? 0.76 : v.suspiciousTld > 0 && v.phishingKeywordHits >= 1 ? 0.71 : 0.09,
    v.nonHttps > 0 && v.subdomainDepth >= 3 ? 0.62 : v.urlLengthNormalized > 0.7 && v.phishingKeywordHits >= 1 ? 0.58 : 0.07,
  ];
  const rfProb = trees.reduce((acc, p) => acc + p, 0) / trees.length;

  const lrScore = Math.round(lr.probability * 100);
  const rfScore = Math.round(rfProb * 100);
  const ensembleScore = Math.min(100, Math.max(0, Math.round(lrScore * 0.48 + rfScore * 0.52)));

  return {
    logisticRegressionScore: lrScore,
    randomForestScore: rfScore,
    ensembleScore,
    topContributors: lr.contributors,
  };
}

export function runUpiMlEnsemble(v: UpiFeatureVector): MlBreakdown {
  const lr = scoreLinearModel(
    [
      { name: 'collect_or_mandate_request', value: v.isCollectOrMandate, weight: 2.35, description: 'Collect/mandate URI debits money when approved' },
      { name: 'brand_impersonation', value: v.brandImpersonationInVpaOrName, weight: 2.6, description: 'VPA or payee name mimics bank/UPI support' },
      { name: 'fraud_note_keywords', value: v.fraudKeywordInNote, weight: 2.05, description: 'Social-engineering claim (refund/KYC/prize) in note' },
      { name: 'embedded_risky_url', value: v.embeddedRiskyUrl, weight: 2.4, description: 'Embedded redirect/callback URL scored risky' },
      { name: 'unknown_or_invalid_psp', value: v.unknownOrSuspiciousPsp, weight: 1.75, description: 'Unrecognized or malformed PSP handle' },
      { name: 'missing_signature', value: v.missingDigitalSignature, weight: 0.75, description: 'Unsigned UPI string without NPCI org signature' },
      { name: 'vpa_name_mismatch', value: v.vpaNameMismatch, weight: 1.2, description: 'Payee display name conflicts with VPA handle' },
      { name: 'high_amount', value: v.highOrSuspiciousAmount, weight: 0.9, description: 'Unusually large pre-filled transaction amount' },
    ],
    -2.3,
  );

  const trees: number[] = [
    v.isCollectOrMandate > 0 && v.fraudKeywordInNote > 0 ? 0.94 : v.isCollectOrMandate > 0 ? 0.72 : 0.08,
    v.brandImpersonationInVpaOrName > 0 && (v.missingDigitalSignature > 0 || v.fraudKeywordInNote > 0) ? 0.92 : v.brandImpersonationInVpaOrName > 0 ? 0.75 : 0.09,
    v.embeddedRiskyUrl > 0 ? 0.88 : v.unknownOrSuspiciousPsp > 0 && v.fraudKeywordInNote > 0 ? 0.81 : 0.1,
    v.vpaNameMismatch > 0 && v.highOrSuspiciousAmount > 0 ? 0.64 : v.missingDigitalSignature > 0 && v.fraudKeywordInNote > 0 ? 0.69 : 0.11,
  ];
  const rfProb = trees.reduce((acc, p) => acc + p, 0) / trees.length;

  const lrScore = Math.round(lr.probability * 100);
  const rfScore = Math.round(rfProb * 100);
  const ensembleScore = Math.min(100, Math.max(0, Math.round(lrScore * 0.5 + rfScore * 0.5)));

  return {
    logisticRegressionScore: lrScore,
    randomForestScore: rfScore,
    ensembleScore,
    topContributors: lr.contributors,
  };
}

export function runApkMlEnsemble(v: ApkFeatureVector): MlBreakdown {
  const lr = scoreLinearModel(
    [
      { name: 'otp_sms_exfil_combo', value: v.otpSmsExfilCombo, weight: 3.1, description: 'SMS read/receive combined with Internet permission (OTP theft vector)' },
      { name: 'accessibility_overlay_combo', value: v.accessibilityOverlayCombo, weight: 3.2, description: 'Accessibility service paired with screen overlay capability' },
      { name: 'silent_installer_combo', value: v.silentInstallerCombo, weight: 2.2, description: 'Package installation permission with boot persistence' },
      { name: 'virus_total_flagged', value: v.virusTotalFlagged, weight: 3.6, description: 'Hash matched malicious detections in VirusTotal' },
      { name: 'impersonated_finance_pkg', value: v.impersonatedFinancePackage, weight: 2.5, description: 'Package name or strings mimic Indian banking/UPI app' },
      { name: 'suspicious_dex_apis', value: Math.min(v.suspiciousDexApiCount / 4, 1), weight: 2.15, description: 'Reflective class loading, shell exec, or bot C2 APIs in DEX' },
      { name: 'embedded_suspicious_urls', value: Math.min(v.embeddedSuspiciousUrlCount / 3, 1), weight: 1.5, description: 'Cleartext or suspicious URLs embedded in bytecode' },
      { name: 'missing_signature', value: v.missingDigitalSignature, weight: 1.75, description: 'No valid APK signing certificate found in META-INF' },
      { name: 'dangerous_permission_ratio', value: v.dangerousPermissionRatio, weight: 1.6, description: 'High proportion of high-risk Android permissions' },
      { name: 'debuggable_flag', value: v.debuggableFlag, weight: 0.9, description: 'Application flagged android:debuggable="true"' },
      { name: 'cleartext_allowed', value: v.cleartextAllowed, weight: 0.85, description: 'Cleartext HTTP network traffic permitted' },
    ],
    -2.55,
  );

  const trees: number[] = [
    v.virusTotalFlagged > 0 ? 0.98 : v.otpSmsExfilCombo > 0 && v.accessibilityOverlayCombo > 0 ? 0.96 : v.otpSmsExfilCombo > 0 ? 0.84 : 0.08,
    v.accessibilityOverlayCombo > 0 && v.suspiciousDexApiCount >= 1 ? 0.93 : v.accessibilityOverlayCombo > 0 ? 0.82 : 0.09,
    v.impersonatedFinancePackage > 0 && (v.otpSmsExfilCombo > 0 || v.missingDigitalSignature > 0) ? 0.9 : v.silentInstallerCombo > 0 ? 0.74 : 0.1,
    v.suspiciousDexApiCount >= 2 && v.dangerousPermissionRatio > 0.35 ? 0.86 : v.missingDigitalSignature > 0 ? 0.68 : 0.07,
    v.embeddedSuspiciousUrlCount >= 1 && (v.cleartextAllowed > 0 || v.debuggableFlag > 0) ? 0.63 : v.dangerousPermissionRatio > 0.45 ? 0.58 : 0.08,
  ];
  const rfProb = trees.reduce((acc, p) => acc + p, 0) / trees.length;

  const lrScore = Math.round(lr.probability * 100);
  const rfScore = Math.round(rfProb * 100);
  const ensembleScore = Math.min(100, Math.max(0, Math.round(lrScore * 0.45 + rfScore * 0.55)));

  return {
    logisticRegressionScore: lrScore,
    randomForestScore: rfScore,
    ensembleScore,
    topContributors: lr.contributors,
  };
}

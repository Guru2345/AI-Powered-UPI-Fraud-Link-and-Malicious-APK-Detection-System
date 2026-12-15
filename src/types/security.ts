export type ScanType = 'url' | 'upi' | 'apk';

export type SecurityClassification = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';

export interface MlFeatureContribution {
  feature: string;
  value: number;
  impact: number;
  description: string;
}

export interface MlBreakdown {
  logisticRegressionScore: number;
  randomForestScore: number;
  ensembleScore: number;
  topContributors: MlFeatureContribution[];
}

export interface SecurityIssue {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  detail: string;
  source: string;
}

export type DataLeakCategory =
  | 'Gallery / Photos & Media'
  | 'Camera'
  | 'Microphone'
  | 'Location / GPS'
  | 'Clipboard'
  | 'Contacts'
  | 'Notifications'
  | 'Credentials & Payment Forms'
  | 'Forced File / APK Download';

export interface WebsitePermissionRisk {
  dataType: DataLeakCategory;
  status: 'DETECTED' | 'UNPROTECTED_HEADER' | 'NOT_DETECTED';
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  detectedSignals: string[];
  leakVector: string;
  mitigation: string;
}

export interface WebsitePermissionLeakReport {
  inspectedUrl: string;
  inspectionMethod: 'live-passive-fetch' | 'synthetic-fixture' | 'html-snippet' | 'skipped-or-unreachable';
  httpStatus?: number | null;
  inspectedHtmlBytes: number;
  inspectedScriptsCount?: number;
  permissionsPolicyHeader: string | null;
  cspHeader: string | null;
  autoDownloadHeader: string | null;
  exfiltrationEndpoints: string[];
  exposedDataTypes: WebsitePermissionRisk[];
  summaryNote: string;
}

export interface UrlTechnicalDetails {
  parsedUrl: string;
  scheme: string;
  hostname: string;
  tld: string;
  isHttps: boolean;
  isIpAddress: boolean;
  isShortener: boolean;
  hasPunycode: boolean;
  redirectChain: string[];
  finalDestination: string;
  impersonatedBrand: string | null;
  domainAgeDays: number | null;
  domainCreatedAt: string | null;
  safeBrowsingStatus: string;
  virusTotalStatus: string;
  permissionLeakAnalysis?: WebsitePermissionLeakReport;
}

export interface UpiTechnicalDetails {
  rawPayload: string;
  action: 'pay' | 'collect' | 'mandate' | 'vpa-only' | 'unknown';
  payeeVpa: string | null;
  vpaHandle: string | null;
  vpaPsp: string | null;
  knownPspBrand: string | null;
  payeeName: string | null;
  amount: string | null;
  currency: string | null;
  transactionNote: string | null;
  merchantCode: string | null;
  hasDigitalSignature: boolean;
  embeddedUrl: string | null;
  embeddedUrlClassification: SecurityClassification | null;
  impersonationTarget: string | null;
}

export interface ApkTechnicalDetails {
  fileName: string;
  fileSizeBytes: number;
  sha256: string;
  md5: string;
  packageName: string | null;
  versionName: string | null;
  versionCode: string | null;
  minSdkVersion: number | null;
  targetSdkVersion: number | null;
  permissions: string[];
  dangerousPermissions: string[];
  permissionCombinations: string[];
  activities: string[];
  services: string[];
  receivers: string[];
  hasAccessibilityService: boolean;
  hasSignature: boolean;
  signatureFiles: string[];
  isDebuggable: boolean;
  allowsCleartextTraffic: boolean;
  dexCount: number;
  suspiciousCodeIndicators: string[];
  embeddedUrls: string[];
  virusTotalStatus: string;
  retentionStatus: string;
}

export interface DetectionReport {
  id: string;
  scanType: ScanType;
  targetName: string;
  normalizedTarget: string;
  classification: SecurityClassification;
  riskScore: number;
  detectedIssues: SecurityIssue[];
  suspiciousIndicators: string[];
  unavailableChecks: string[];
  mlBreakdown: MlBreakdown;
  technicalDetails: UrlTechnicalDetails | UpiTechnicalDetails | ApkTechnicalDetails;
  analysisExplanation: string;
  recommendedAction: string;
  aiExplanationSource: 'gemini' | 'deterministic-fallback';
  safetyDisclaimer: string;
  sha256: string | null;
  createdAt: string;
}

export interface DashboardSummary {
  totalScans: number;
  totalUrlsScanned: number;
  totalUpiScanned: number;
  totalApksScanned: number;
  safeCount: number;
  suspiciousCount: number;
  maliciousCount: number;
  averageRiskScore: number;
  recentScans: DetectionReport[];
  dailyTrend: Array<{
    date: string;
    safe: number;
    suspicious: number;
    malicious: number;
  }>;
  topThreatCategories: Array<{
    label: string;
    count: number;
  }>;
}

export interface SystemCapabilities {
  geminiConfigured: boolean;
  safeBrowsingConfigured: boolean;
  virusTotalConfigured: boolean;
  maxApkSizeMb: number;
  apkRetentionPolicy: string;
}

export interface BatchScanResponse {
  reports: DetectionReport[];
  errors: Array<{ target: string; error: string }>;
  extractedCount?: number;
}


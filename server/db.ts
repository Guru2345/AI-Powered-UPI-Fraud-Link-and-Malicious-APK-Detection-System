import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { DashboardSummary, DetectionReport, ScanType, SecurityClassification } from '../src/types/security.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'security_scans.db');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('url', 'upi', 'apk')),
    target_name TEXT NOT NULL,
    normalized_target TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('SAFE', 'SUSPICIOUS', 'MALICIOUS')),
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    detected_issues TEXT NOT NULL,
    suspicious_indicators TEXT NOT NULL,
    unavailable_checks TEXT NOT NULL,
    ml_breakdown TEXT NOT NULL,
    technical_details TEXT NOT NULL,
    analysis_explanation TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    ai_explanation_source TEXT NOT NULL,
    safety_disclaimer TEXT NOT NULL,
    sha256 TEXT,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);
  CREATE INDEX IF NOT EXISTS idx_scans_classification ON scans(classification);

  CREATE TABLE IF NOT EXISTS apk_retention_log (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    original_name TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    quarantine_path TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    deleted_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('QUARANTINED', 'DELETED'))
  );
`);

interface ScanRow {
  id: string;
  scan_type: ScanType;
  target_name: string;
  normalized_target: string;
  classification: SecurityClassification;
  risk_score: number;
  detected_issues: string;
  suspicious_indicators: string;
  unavailable_checks: string;
  ml_breakdown: string;
  technical_details: string;
  analysis_explanation: string;
  recommended_action: string;
  ai_explanation_source: 'gemini' | 'deterministic-fallback';
  safety_disclaimer: string;
  sha256: string | null;
  created_at: string;
}

function mapRowToReport(row: ScanRow): DetectionReport {
  return {
    id: row.id,
    scanType: row.scan_type,
    targetName: row.target_name,
    normalizedTarget: row.normalized_target,
    classification: row.classification,
    riskScore: row.risk_score,
    detectedIssues: JSON.parse(row.detected_issues),
    suspiciousIndicators: JSON.parse(row.suspicious_indicators),
    unavailableChecks: JSON.parse(row.unavailable_checks),
    mlBreakdown: JSON.parse(row.ml_breakdown),
    technicalDetails: JSON.parse(row.technical_details),
    analysisExplanation: row.analysis_explanation,
    recommendedAction: row.recommended_action,
    aiExplanationSource: row.ai_explanation_source,
    safetyDisclaimer: row.safety_disclaimer,
    sha256: row.sha256,
    createdAt: row.created_at,
  };
}

const insertScanStmt = db.prepare(`
  INSERT INTO scans (
    id, scan_type, target_name, normalized_target, classification, risk_score,
    detected_issues, suspicious_indicators, unavailable_checks, ml_breakdown,
    technical_details, analysis_explanation, recommended_action, ai_explanation_source,
    safety_disclaimer, sha256, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);

export function saveScanReport(report: DetectionReport): void {
  insertScanStmt.run(
    report.id,
    report.scanType,
    report.targetName,
    report.normalizedTarget,
    report.classification,
    report.riskScore,
    JSON.stringify(report.detectedIssues),
    JSON.stringify(report.suspiciousIndicators),
    JSON.stringify(report.unavailableChecks),
    JSON.stringify(report.mlBreakdown),
    JSON.stringify(report.technicalDetails),
    report.analysisExplanation,
    report.recommendedAction,
    report.aiExplanationSource,
    report.safetyDisclaimer,
    report.sha256,
    report.createdAt,
  );
}

export function getScanById(id: string): DetectionReport | null {
  const row = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRow | undefined;
  return row ? mapRowToReport(row) : null;
}

export function listScans(options?: {
  scanType?: ScanType | 'all';
  classification?: SecurityClassification | 'all';
  search?: string;
  limit?: number;
}): DetectionReport[] {
  const conditions: string[] = [];
  const params: Array<string | number> = [];

  if (options?.scanType && options.scanType !== 'all') {
    conditions.push('scan_type = ?');
    params.push(options.scanType);
  }
  if (options?.classification && options.classification !== 'all') {
    conditions.push('classification = ?');
    params.push(options.classification);
  }
  if (options?.search && options.search.trim().length > 0) {
    conditions.push('(target_name LIKE ? OR normalized_target LIKE ? OR suspicious_indicators LIKE ?)');
    const q = `%${options.search.trim()}%`;
    params.push(q, q, q);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const limit = Math.min(Math.max(options?.limit ?? 100, 1), 250);
  params.push(limit);

  const rows = db
    .prepare(`SELECT * FROM scans ${whereClause} ORDER BY created_at DESC LIMIT ?`)
    .all(...params) as unknown as ScanRow[];

  return rows.map(mapRowToReport);
}

export function deleteScanById(id: string): boolean {
  const result = db.prepare('DELETE FROM scans WHERE id = ?').run(id);
  return Number(result.changes) > 0;
}

export function getDashboardSummary(): DashboardSummary {
  const counts = db
    .prepare(`
      SELECT
        COUNT(*) as total_scans,
        SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END) as total_urls,
        SUM(CASE WHEN scan_type = 'upi' THEN 1 ELSE 0 END) as total_upi,
        SUM(CASE WHEN scan_type = 'apk' THEN 1 ELSE 0 END) as total_apks,
        SUM(CASE WHEN classification = 'SAFE' THEN 1 ELSE 0 END) as safe_count,
        SUM(CASE WHEN classification = 'SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious_count,
        SUM(CASE WHEN classification = 'MALICIOUS' THEN 1 ELSE 0 END) as malicious_count,
        COALESCE(AVG(risk_score), 0) as avg_risk
      FROM scans
    `)
    .get() as {
      total_scans: number;
      total_urls: number | null;
      total_upi: number | null;
      total_apks: number | null;
      safe_count: number | null;
      suspicious_count: number | null;
      malicious_count: number | null;
      avg_risk: number;
    };

  const recentRows = db
    .prepare('SELECT * FROM scans ORDER BY created_at DESC LIMIT 20')
    .all() as unknown as ScanRow[];

  const recentScans = recentRows.map(mapRowToReport);

  const trendRows = db
    .prepare(`
      SELECT
        substr(created_at, 1, 10) as day,
        SUM(CASE WHEN classification = 'SAFE' THEN 1 ELSE 0 END) as safe,
        SUM(CASE WHEN classification = 'SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious,
        SUM(CASE WHEN classification = 'MALICIOUS' THEN 1 ELSE 0 END) as malicious
      FROM scans
      GROUP BY substr(created_at, 1, 10)
      ORDER BY day ASC
      LIMIT 14
    `)
    .all() as unknown as Array<{ day: string; safe: number; suspicious: number; malicious: number }>;

  const allScans = db
    .prepare('SELECT detected_issues FROM scans ORDER BY created_at DESC LIMIT 200')
    .all() as unknown as Array<{ detected_issues: string }>;

  const categoryCounts = new Map<string, number>();
  for (const row of allScans) {
    try {
      const issues = JSON.parse(row.detected_issues) as Array<{ title: string }>;
      for (const issue of issues) {
        categoryCounts.set(issue.title, (categoryCounts.get(issue.title) ?? 0) + 1);
      }
    } catch {
      // ignore malformed historical rows
    }
  }

  const topThreatCategories = Array.from(categoryCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([label, count]) => ({ label, count }));

  return {
    totalScans: counts.total_scans ?? 0,
    totalUrlsScanned: counts.total_urls ?? 0,
    totalUpiScanned: counts.total_upi ?? 0,
    totalApksScanned: counts.total_apks ?? 0,
    safeCount: counts.safe_count ?? 0,
    suspiciousCount: counts.suspicious_count ?? 0,
    maliciousCount: counts.malicious_count ?? 0,
    averageRiskScore: Math.round(counts.avg_risk ?? 0),
    recentScans,
    dailyTrend: trendRows.map((r) => ({
      date: r.day,
      safe: r.safe ?? 0,
      suspicious: r.suspicious ?? 0,
      malicious: r.malicious ?? 0,
    })),
    topThreatCategories,
  };
}

export function recordApkQuarantine(entry: {
  id: string;
  sha256: string;
  originalName: string;
  fileSize: number;
  quarantinePath: string;
  uploadedAt: string;
  expiresAt: string;
}): void {
  db.prepare(`
    INSERT INTO apk_retention_log (
      id, sha256, original_name, file_size, quarantine_path, uploaded_at, expires_at, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'QUARANTINED')
  `).run(
    entry.id,
    entry.sha256,
    entry.originalName,
    entry.fileSize,
    entry.quarantinePath,
    entry.uploadedAt,
    entry.expiresAt,
  );
}

export function markApkDeleted(id: string, deletedAt: string): void {
  db.prepare(`
    UPDATE apk_retention_log
    SET deleted_at = ?, status = 'DELETED'
    WHERE id = ?
  `).run(deletedAt, id);
}

export function purgeExpiredQuarantinedApks(quarantineDir: string): number {
  const nowIso = new Date().toISOString();
  const expired = db
    .prepare(`SELECT id, quarantine_path FROM apk_retention_log WHERE status = 'QUARANTINED' AND expires_at <= ?`)
    .all(nowIso) as unknown as Array<{ id: string; quarantine_path: string }>;

  let deletedCount = 0;
  for (const row of expired) {
    const resolved = path.resolve(row.quarantine_path);
    if (resolved.startsWith(path.resolve(quarantineDir) + path.sep) && fs.existsSync(resolved)) {
      fs.unlinkSync(resolved);
    }
    markApkDeleted(row.id, nowIso);
    deletedCount += 1;
  }
  return deletedCount;
}

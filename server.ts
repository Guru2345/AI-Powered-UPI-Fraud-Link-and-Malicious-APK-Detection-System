import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import multer from 'multer';
import { createServer as createViteServer } from 'vite';
import type { DetectionReport } from './src/types/security.ts';
import { analyzeApkBuffer } from './server/apkAnalyzer.ts';
import { buildSyntheticSampleApk } from './server/axmlParser.ts';
import {
  deleteScanById,
  getDashboardSummary,
  getScanById,
  listScans,
  markApkDeleted,
  purgeExpiredQuarantinedApks,
  recordApkQuarantine,
  saveScanReport,
} from './server/db.ts';
import { generateThreatExplanation } from './server/geminiExplainer.ts';
import { analyzeHtmlPermissionLeaks, buildPermissionLeakFixture } from './server/permissionLeakAnalyzer.ts';
import { analyzeUpiPayload } from './server/upiAnalyzer.ts';
import { analyzeUrl } from './server/urlAnalyzer.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const MAX_APK_BYTES = 50 * 1024 * 1024; // 50 MB limit
const QUARANTINE_DIR = path.resolve(process.cwd(), 'quarantine_apks');
const SAFETY_DISCLAIMER =
  'A SAFE classification indicates no known threats were detected by current static, heuristic, ML, and configured threat-intelligence checks. It does not guarantee complete safety—always verify the sender, merchant, or app publisher independently.';

if (!fs.existsSync(QUARANTINE_DIR)) {
  fs.mkdirSync(QUARANTINE_DIR, { recursive: true });
}

// Clean up any leftover quarantined files on startup
purgeExpiredQuarantinedApks(QUARANTINE_DIR);

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, QUARANTINE_DIR),
    filename: (_req, _file, cb) => cb(null, `${crypto.randomUUID()}.apk.quarantine`),
  }),
  limits: {
    fileSize: MAX_APK_BYTES,
    files: 1,
  },
});

function isValidHttpUrl(input: unknown): input is string {
  return typeof input === 'string' && input.trim().length >= 3 && input.trim().length <= 2048;
}

async function runApkScanPipeline(fileBuffer: Buffer, originalName: string, retentionStatus: string): Promise<DetectionReport> {
  const result = await analyzeApkBuffer(fileBuffer, originalName, retentionStatus);
  const aiResult = await generateThreatExplanation({
    scanType: 'apk',
    classification: result.classification,
    riskScore: result.riskScore,
    detectedIssues: result.detectedIssues,
    suspiciousIndicators: result.suspiciousIndicators,
    mlSummary: result.mlBreakdown,
  });

  const unavailableChecks = [...result.unavailableChecks];
  if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

  const report: DetectionReport = {
    id: crypto.randomUUID(),
    scanType: 'apk',
    targetName: originalName,
    normalizedTarget: result.normalizedTarget,
    classification: result.classification,
    riskScore: result.riskScore,
    detectedIssues: result.detectedIssues,
    suspiciousIndicators: result.suspiciousIndicators,
    unavailableChecks,
    mlBreakdown: result.mlBreakdown,
    technicalDetails: result.technicalDetails,
    analysisExplanation: aiResult.analysisExplanation,
    recommendedAction: aiResult.recommendedAction,
    aiExplanationSource: aiResult.source,
    safetyDisclaimer: SAFETY_DISCLAIMER,
    sha256: result.sha256,
    createdAt: new Date().toISOString(),
  };

  saveScanReport(report);
  return report;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      capabilities: {
        geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
        safeBrowsingConfigured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
        virusTotalConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
        maxApkSizeMb: 50,
        apkRetentionPolicy: 'Immediate secure purge upon static analysis completion',
      },
    });
  });

  app.get('/api/dashboard', (_req, res) => {
    try {
      res.json(getDashboardSummary());
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load dashboard summary' });
    }
  });

  app.get('/api/scans', (req, res) => {
    try {
      const scanType = req.query.type as 'all' | 'url' | 'upi' | 'apk' | undefined;
      const classification = req.query.classification as 'all' | 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | undefined;
      const search = typeof req.query.q === 'string' ? req.query.q : undefined;
      const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 100;
      res.json({ scans: listScans({ scanType, classification, search, limit }) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to query scan history' });
    }
  });

  app.get('/api/scans/:id', (req, res) => {
    const scan = getScanById(req.params.id);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found' });
      return;
    }
    res.json(scan);
  });

  app.delete('/api/scans/:id', (req, res) => {
    const deleted = deleteScanById(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Scan report not found' });
      return;
    }
    res.json({ deleted: true });
  });

  app.post('/api/scan/url', async (req, res) => {
    const { url } = req.body as { url?: unknown };
    if (!isValidHttpUrl(url)) {
      res.status(400).json({ error: 'Please provide a valid URL (between 3 and 2048 characters).' });
      return;
    }

    try {
      const analysis = await analyzeUrl(url);
      const aiResult = await generateThreatExplanation({
        scanType: 'url',
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        mlSummary: analysis.mlBreakdown,
      });

      const unavailableChecks = [...analysis.unavailableChecks];
      if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

      const report: DetectionReport = {
        id: crypto.randomUUID(),
        scanType: 'url',
        targetName: url.trim(),
        normalizedTarget: analysis.normalizedTarget,
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        unavailableChecks,
        mlBreakdown: analysis.mlBreakdown,
        technicalDetails: analysis.technicalDetails,
        analysisExplanation: aiResult.analysisExplanation,
        recommendedAction: aiResult.recommendedAction,
        aiExplanationSource: aiResult.source,
        safetyDisclaimer: SAFETY_DISCLAIMER,
        sha256: null,
        createdAt: new Date().toISOString(),
      };

      saveScanReport(report);
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'URL analysis failed' });
    }
  });

  app.post('/api/scan/upi', async (req, res) => {
    const { payload } = req.body as { payload?: unknown };
    if (typeof payload !== 'string' || payload.trim().length === 0 || payload.length > 4096) {
      res.status(400).json({ error: 'Provide a valid UPI payment URI, QR string, or VPA ID.' });
      return;
    }

    try {
      const analysis = await analyzeUpiPayload(payload);
      const aiResult = await generateThreatExplanation({
        scanType: 'upi',
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        mlSummary: analysis.mlBreakdown,
      });

      const unavailableChecks = [...analysis.unavailableChecks];
      if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

      const report: DetectionReport = {
        id: crypto.randomUUID(),
        scanType: 'upi',
        targetName: analysis.technicalDetails.payeeVpa ?? payload.trim().slice(0, 80),
        normalizedTarget: analysis.normalizedTarget,
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        unavailableChecks,
        mlBreakdown: analysis.mlBreakdown,
        technicalDetails: analysis.technicalDetails,
        analysisExplanation: aiResult.analysisExplanation,
        recommendedAction: aiResult.recommendedAction,
        aiExplanationSource: aiResult.source,
        safetyDisclaimer: SAFETY_DISCLAIMER,
        sha256: null,
        createdAt: new Date().toISOString(),
      };

      saveScanReport(report);
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'UPI payload analysis failed' });
    }
  });

  app.post('/api/scan/apk', (req, res) => {
    upload.single('apk')(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (uploadErr instanceof multer.MulterError && uploadErr.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ error: 'APK file exceeds the 50 MB maximum upload limit.' });
          return;
        }
        res.status(400).json({ error: uploadErr instanceof Error ? uploadErr.message : 'File upload failed' });
        return;
      }

      const file = req.file;
      if (!file) {
        res.status(400).json({ error: 'No APK file uploaded. Select an .apk package under 50 MB.' });
        return;
      }

      const safeFileName = path.basename(file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
      const resolvedPath = path.resolve(file.path);
      if (!resolvedPath.startsWith(QUARANTINE_DIR + path.sep)) {
        res.status(400).json({ error: 'Invalid upload path.' });
        return;
      }

      const retentionId = crypto.randomUUID();
      const uploadedAt = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 60_000).toISOString();

      try {
        const buffer = fs.readFileSync(resolvedPath);
        const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

        recordApkQuarantine({
          id: retentionId,
          sha256,
          originalName: safeFileName,
          fileSize: buffer.length,
          quarantinePath: resolvedPath,
          uploadedAt,
          expiresAt,
        });

        const report = await runApkScanPipeline(
          buffer,
          safeFileName,
          'Quarantined during static analysis and permanently deleted immediately after inspection',
        );
        res.json(report);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'APK static analysis failed' });
      } finally {
        if (fs.existsSync(resolvedPath)) {
          fs.unlinkSync(resolvedPath);
        }
        markApkDeleted(retentionId, new Date().toISOString());
      }
    });
  });

  app.get('/api/presets', (_req, res) => {
    try {
      const readJson = (name: string) =>
        JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'src/presets', name), 'utf8'));
      res.json({
        urls: readJson('url-examples.json'),
        upi: readJson('upi-examples.json'),
        apks: readJson('apk-examples.json'),
        permissionLeaks: readJson('permission-leak-examples.json'),
        smsAndBatch: readJson('sms-batch-examples.json'),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load presets' });
    }
  });

  app.post('/api/scan/apk-sample', async (req, res) => {
    const { variant } = req.body as { variant?: string };
    const chosen = typeof variant === 'string' && variant.trim().length > 0 ? variant.trim() : 'suspicious';
    try {
      const sample = buildSyntheticSampleApk(chosen);
      const report = await runApkScanPipeline(
        sample.buffer,
        sample.fileName,
        'In-memory synthetic test APK fixture (never executed; discarded after static analysis)',
      );
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Synthetic APK scan failed' });
    }
  });

  async function scanSingleStringTarget(rawTarget: string): Promise<DetectionReport> {
    const trimmed = rawTarget.trim();
    const isUpi =
      /^upi:\/\//i.test(trimmed) ||
      (/^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$/.test(trimmed) && !trimmed.includes('/'));

    if (isUpi) {
      const analysis = await analyzeUpiPayload(trimmed);
      const aiResult = await generateThreatExplanation({
        scanType: 'upi',
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        mlSummary: analysis.mlBreakdown,
      });
      const unavailableChecks = [...analysis.unavailableChecks];
      if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

      const report: DetectionReport = {
        id: crypto.randomUUID(),
        scanType: 'upi',
        targetName: analysis.technicalDetails.payeeVpa ?? trimmed.slice(0, 80),
        normalizedTarget: analysis.normalizedTarget,
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        unavailableChecks,
        mlBreakdown: analysis.mlBreakdown,
        technicalDetails: analysis.technicalDetails,
        analysisExplanation: aiResult.analysisExplanation,
        recommendedAction: aiResult.recommendedAction,
        aiExplanationSource: aiResult.source,
        safetyDisclaimer: SAFETY_DISCLAIMER,
        sha256: null,
        createdAt: new Date().toISOString(),
      };
      saveScanReport(report);
      return report;
    }

    const analysis = await analyzeUrl(trimmed);
    const aiResult = await generateThreatExplanation({
      scanType: 'url',
      classification: analysis.classification,
      riskScore: analysis.riskScore,
      detectedIssues: analysis.detectedIssues,
      suspiciousIndicators: analysis.suspiciousIndicators,
      mlSummary: analysis.mlBreakdown,
    });
    const unavailableChecks = [...analysis.unavailableChecks];
    if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

    const report: DetectionReport = {
      id: crypto.randomUUID(),
      scanType: 'url',
      targetName: trimmed,
      normalizedTarget: analysis.normalizedTarget,
      classification: analysis.classification,
      riskScore: analysis.riskScore,
      detectedIssues: analysis.detectedIssues,
      suspiciousIndicators: analysis.suspiciousIndicators,
      unavailableChecks,
      mlBreakdown: analysis.mlBreakdown,
      technicalDetails: analysis.technicalDetails,
      analysisExplanation: aiResult.analysisExplanation,
      recommendedAction: aiResult.recommendedAction,
      aiExplanationSource: aiResult.source,
      safetyDisclaimer: SAFETY_DISCLAIMER,
      sha256: null,
      createdAt: new Date().toISOString(),
    };
    saveScanReport(report);
    return report;
  }

  app.post('/api/scan/batch', async (req, res) => {
    const { targets } = req.body as { targets?: unknown };
    if (!Array.isArray(targets) || targets.length === 0) {
      res.status(400).json({ error: 'Provide between 1 and 15 URLs or UPI targets to scan.' });
      return;
    }
    const cleanTargets = Array.from(
      new Set(
        targets
          .filter((t): t is string => typeof t === 'string' && t.trim().length >= 3)
          .map((t) => t.trim()),
      ),
    ).slice(0, 15);

    if (cleanTargets.length === 0) {
      res.status(400).json({ error: 'No valid targets found in batch input.' });
      return;
    }

    const reports: DetectionReport[] = [];
    const errors: Array<{ target: string; error: string }> = [];

    for (const target of cleanTargets) {
      try {
        reports.push(await scanSingleStringTarget(target));
      } catch (err) {
        errors.push({ target, error: err instanceof Error ? err.message : 'Scan failed' });
      }
    }

    res.json({ reports, errors });
  });

  app.post('/api/scan/extract-message', async (req, res) => {
    const { message } = req.body as { message?: unknown };
    if (typeof message !== 'string' || message.trim().length < 4 || message.length > 10000) {
      res.status(400).json({ error: 'Paste an SMS, WhatsApp, or email message (4 to 10,000 characters).' });
      return;
    }

    const upiMatches = message.match(/upi:\/\/[^\s"'<>]+/gi) ?? [];
    const urlMatches = message.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
    // Match VPA handles (excluding common email domains unless paired with known UPI context or non-standard domain)
    const vpaCandidates = (message.match(/\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}\b/g) ?? []).filter((candidate) => {
      const domain = candidate.split('@')[1]?.toLowerCase() ?? '';
      return !['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'icloud.com'].includes(domain);
    });

    const extracted = Array.from(
      new Set([...upiMatches, ...urlMatches, ...vpaCandidates].map((s) => s.replace(/[.,;!?)]+$/, ''))),
    ).slice(0, 15);

    if (extracted.length === 0) {
      res.status(400).json({
        error: 'No URLs, upi:// payment links, or UPI VPA handles were detected in the pasted message.',
      });
      return;
    }

    const reports: DetectionReport[] = [];
    const errors: Array<{ target: string; error: string }> = [];
    for (const target of extracted) {
      try {
        reports.push(await scanSingleStringTarget(target));
      } catch (err) {
        errors.push({ target, error: err instanceof Error ? err.message : 'Scan failed' });
      }
    }

    res.json({ reports, errors, extractedCount: extracted.length });
  });

  app.post('/api/scan/url-permissions', async (req, res) => {
    const { url, htmlSnippet, useLeakDemo } = req.body as {
      url?: unknown;
      htmlSnippet?: unknown;
      useLeakDemo?: unknown;
    };

    try {
      if (useLeakDemo === true) {
        const fixture = buildPermissionLeakFixture();
        const leakReport = analyzeHtmlPermissionLeaks(fixture.html, {}, fixture.url, 'synthetic-fixture');
        const analysis = await analyzeUrl(fixture.url, {
          skipNetworkProbes: true,
          permissionLeakOverride: leakReport,
        });
        const aiResult = await generateThreatExplanation({
          scanType: 'url',
          classification: analysis.classification,
          riskScore: analysis.riskScore,
          detectedIssues: analysis.detectedIssues,
          suspiciousIndicators: analysis.suspiciousIndicators,
          mlSummary: analysis.mlBreakdown,
        });
        const report: DetectionReport = {
          id: crypto.randomUUID(),
          scanType: 'url',
          targetName: `${fixture.url} (Synthetic Leak Fixture)`,
          normalizedTarget: analysis.normalizedTarget,
          classification: analysis.classification,
          riskScore: analysis.riskScore,
          detectedIssues: analysis.detectedIssues,
          suspiciousIndicators: analysis.suspiciousIndicators,
          unavailableChecks: aiResult.unavailableNote ? [aiResult.unavailableNote] : [],
          mlBreakdown: analysis.mlBreakdown,
          technicalDetails: analysis.technicalDetails,
          analysisExplanation: aiResult.analysisExplanation,
          recommendedAction: aiResult.recommendedAction,
          aiExplanationSource: aiResult.source,
          safetyDisclaimer: SAFETY_DISCLAIMER,
          sha256: null,
          createdAt: new Date().toISOString(),
        };
        saveScanReport(report);
        res.json(report);
        return;
      }

      const hasSnippet = typeof htmlSnippet === 'string' && htmlSnippet.trim().length > 0;
      const effectiveUrl = isValidHttpUrl(url)
        ? url.trim()
        : hasSnippet
          ? 'https://pasted-page-snippet.local/'
          : '';

      if (!effectiveUrl) {
        res.status(400).json({ error: 'Provide a website URL or paste an HTML/JS snippet to inspect.' });
        return;
      }

      const override = hasSnippet
        ? analyzeHtmlPermissionLeaks(htmlSnippet.slice(0, 512_000), {}, effectiveUrl, 'html-snippet')
        : undefined;

      const analysis = await analyzeUrl(effectiveUrl, {
        skipNetworkProbes: hasSnippet,
        permissionLeakOverride: override,
      });

      const aiResult = await generateThreatExplanation({
        scanType: 'url',
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        mlSummary: analysis.mlBreakdown,
      });

      const unavailableChecks = [...analysis.unavailableChecks];
      if (aiResult.unavailableNote) unavailableChecks.push(aiResult.unavailableNote);

      const report: DetectionReport = {
        id: crypto.randomUUID(),
        scanType: 'url',
        targetName: isValidHttpUrl(url) ? url.trim() : 'Pasted HTML / Script Snippet',
        normalizedTarget: analysis.normalizedTarget,
        classification: analysis.classification,
        riskScore: analysis.riskScore,
        detectedIssues: analysis.detectedIssues,
        suspiciousIndicators: analysis.suspiciousIndicators,
        unavailableChecks,
        mlBreakdown: analysis.mlBreakdown,
        technicalDetails: analysis.technicalDetails,
        analysisExplanation: aiResult.analysisExplanation,
        recommendedAction: aiResult.recommendedAction,
        aiExplanationSource: aiResult.source,
        safetyDisclaimer: SAFETY_DISCLAIMER,
        sha256: null,
        createdAt: new Date().toISOString(),
      };

      saveScanReport(report);
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Permission & data-leak inspection failed' });
    }
  });


  // Periodic quarantine sweep every 5 minutes
  setInterval(() => {
    purgeExpiredQuarantinedApks(QUARANTINE_DIR);
  }, 5 * 60_000).unref();

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Security analysis server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();

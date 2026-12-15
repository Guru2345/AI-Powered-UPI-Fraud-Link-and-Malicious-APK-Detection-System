import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Info,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { useState } from 'react';
import type {
  ApkTechnicalDetails,
  DetectionReport,
  SecurityClassification,
  UpiTechnicalDetails,
  UrlTechnicalDetails,
} from '../types/security';

interface ReportViewProps {
  report: DetectionReport;
  onClose?: () => void;
}

export function ClassificationLabel({ classification }: { classification: SecurityClassification }) {
  if (classification === 'MALICIOUS') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-xs font-semibold tracking-wide text-red-400 whitespace-nowrap shrink-0">
        <ShieldX className="h-3.5 w-3.5" aria-hidden="true" />
        MALICIOUS
      </span>
    );
  }
  if (classification === 'SUSPICIOUS') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-semibold tracking-wide text-amber-300 whitespace-nowrap shrink-0">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        SUSPICIOUS
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-xs font-semibold tracking-wide text-emerald-400 whitespace-nowrap shrink-0">
      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
      SAFE
    </span>
  );
}

function getScoreStrokeColor(score: number): string {
  if (score >= 70) return '#EF4444';
  if (score >= 30) return '#F59E0B';
  return '#10B981';
}

function getScoreTextColor(score: number): string {
  if (score >= 70) return 'text-red-400';
  if (score >= 30) return 'text-amber-300';
  return 'text-emerald-400';
}

function RiskGaugeSvg({ score }: { score: number }) {
  const clamped = Math.min(100, Math.max(0, score));
  const radius = 52;
  const circumference = Math.PI * radius; // semi-circle arc length
  const strokeDashoffset = circumference - (clamped / 100) * circumference;
  const strokeColor = getScoreStrokeColor(clamped);

  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 132 76" className="h-24 w-36 overflow-visible" aria-label={`Risk score ${clamped} out of 100`}>
        <path
          d="M 14 66 A 52 52 0 0 1 118 66"
          fill="none"
          stroke="#1E293B"
          strokeWidth="10"
          strokeLinecap="round"
        />
        <path
          d="M 14 66 A 52 52 0 0 1 118 66"
          fill="none"
          stroke={strokeColor}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{ transition: 'stroke-dashoffset 320ms cubic-bezier(0.16, 1, 0.3, 1)' }}
        />
        <text
          x="66"
          y="54"
          textAnchor="middle"
          className="fill-slate-100 font-mono text-2xl font-bold"
          style={{ fontVariantNumeric: 'tabular-nums' }}
        >
          {clamped}
        </text>
        <text x="66" y="70" textAnchor="middle" className="fill-slate-500 font-mono text-[10px]">
          RISK / 100
        </text>
      </svg>
    </div>
  );
}

export function ReportView({ report, onClose }: ReportViewProps) {
  const [copiedSummary, setCopiedSummary] = useState(false);

  const typeLabel =
    report.scanType === 'url' ? 'URL Analysis' : report.scanType === 'upi' ? 'UPI / QR Analysis' : 'APK Static Analysis';

  function handleDownloadJson() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-report-${report.scanType}-${report.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleCopyAdvisory() {
    const lines = [
      `Security Classification: ${report.classification} (${report.riskScore}/100)`,
      `Target: ${report.targetName}`,
      `Type: ${typeLabel}`,
      `Analysis: ${report.analysisExplanation}`,
      `Recommended Action: ${report.recommendedAction}`,
      report.suspiciousIndicators.length > 0 ? `Indicators: ${report.suspiciousIndicators.join('; ')}` : '',
      `Note: ${report.safetyDisclaimer}`,
    ]
      .filter(Boolean)
      .join('\n');
    void navigator.clipboard.writeText(lines);
    setCopiedSummary(true);
    setTimeout(() => setCopiedSummary(false), 1800);
  }

  const maxImpact = Math.max(...report.mlBreakdown.topContributors.map((c) => c.impact), 1);

  return (
    <section
      aria-label="Detection Result Report"
      className="rounded-xl border border-slate-800 bg-[#0F1623] text-slate-100"
    >
      {/* Header row */}
      <div className="flex flex-col gap-4 border-b border-slate-800 p-6 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span>{typeLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{new Date(report.createdAt).toLocaleString()}</span>
            {report.sha256 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono">SHA-256 {report.sha256.slice(0, 16)}…</span>
              </>
            )}
          </div>
          <h3 className="break-all font-mono text-base font-semibold text-slate-100 sm:text-lg">
            {report.targetName}
          </h3>
          {report.normalizedTarget !== report.targetName && (
            <p className="break-all text-xs text-slate-400">
              Normalized Target: <span className="font-mono text-slate-300">{report.normalizedTarget}</span>
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <ClassificationLabel classification={report.classification} />
          <button
            type="button"
            onClick={handleCopyAdvisory}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap shrink-0"
          >
            {copiedSummary ? <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            {copiedSummary ? 'Copied' : 'Copy Advisory'}
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export JSON
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              Close
            </button>
          )}
        </div>
      </div>

      {/* Risk Gauge + ML Ensemble + AI Analysis */}
      <div className="grid gap-6 border-b border-slate-800 p-6 lg:grid-cols-12">
        <div className="flex flex-col items-center justify-between gap-4 sm:flex-row lg:col-span-5 lg:flex-col lg:items-stretch">
          <div className="flex items-center gap-6">
            <RiskGaugeSvg score={report.riskScore} />
            <div className="space-y-1.5 text-xs">
              <div>
                <span className="text-slate-400">Logistic Regression: </span>
                <span className={`font-mono font-semibold tabular-nums ${getScoreTextColor(report.mlBreakdown.logisticRegressionScore)}`}>
                  {report.mlBreakdown.logisticRegressionScore}/100
                </span>
              </div>
              <div>
                <span className="text-slate-400">Random Forest: </span>
                <span className={`font-mono font-semibold tabular-nums ${getScoreTextColor(report.mlBreakdown.randomForestScore)}`}>
                  {report.mlBreakdown.randomForestScore}/100
                </span>
              </div>
              <div>
                <span className="text-slate-400">Ensemble Risk: </span>
                <span className={`font-mono font-semibold tabular-nums ${getScoreTextColor(report.riskScore)}`}>
                  {report.riskScore}/100
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-3 lg:col-span-7 lg:border-l lg:border-slate-800 lg:pl-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-sm font-semibold text-slate-100">Analysis Explanation</h4>
            <span className="text-xs text-slate-400">
              {report.aiExplanationSource === 'gemini' ? 'Gemini AI + Deterministic Engine' : 'Deterministic Engine Summary'}
            </span>
          </div>
          <p className="text-sm leading-relaxed text-slate-300">{report.analysisExplanation}</p>
          <div className="border-t border-slate-800/80 pt-3">
            <div className="text-xs font-semibold text-sky-400">Recommended User Action</div>
            <p className="mt-1 text-sm leading-relaxed text-slate-200">{report.recommendedAction}</p>
          </div>
        </div>
      </div>

      {/* Detected Issues & Suspicious Indicators + ML Feature Weight Bars */}
      <div className="grid gap-6 border-b border-slate-800 p-6 lg:grid-cols-2">
        <div className="space-y-3">
          <h4 className="text-sm font-semibold text-slate-100">
            Detected Security Issues ({report.detectedIssues.length})
          </h4>
          {report.detectedIssues.length === 0 ? (
            <div className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-[#090D16] p-4 text-sm text-slate-400">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <span>No explicit malicious patterns or high-severity security violations were flagged.</span>
            </div>
          ) : (
            <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#090D16]">
              {report.detectedIssues.map((issue) => (
                <li key={issue.id} className="p-3.5">
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-sm font-medium text-slate-100">{issue.title}</span>
                    <span
                      className={`font-mono text-xs font-semibold uppercase ${
                        issue.severity === 'critical'
                          ? 'text-red-400'
                          : issue.severity === 'high'
                            ? 'text-amber-300'
                            : 'text-sky-400'
                      }`}
                    >
                      {issue.severity}
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">{issue.detail}</p>
                  <div className="mt-1.5 text-[11px] text-slate-500">Source: {issue.source}</div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="space-y-5">
          <div className="space-y-3">
            <h4 className="text-sm font-semibold text-slate-100">
              Suspicious Indicators ({report.suspiciousIndicators.length})
            </h4>
            {report.suspiciousIndicators.length === 0 ? (
              <p className="text-sm text-slate-400">No suspicious indicators triggered during inspection.</p>
            ) : (
              <ul className="space-y-2">
                {report.suspiciousIndicators.map((ind, idx) => (
                  <li key={idx} className="flex items-start gap-2 text-sm text-slate-300">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                    <span>{ind}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {report.mlBreakdown.topContributors.length > 0 && (
            <div className="space-y-2.5 border-t border-slate-800 pt-4">
              <h4 className="text-xs font-semibold text-slate-300">ML Feature Impact Breakdown</h4>
              <div className="space-y-2.5">
                {report.mlBreakdown.topContributors.map((c) => {
                  const widthPct = Math.max(10, Math.round((c.impact / maxImpact) * 100));
                  return (
                    <div key={c.feature} className="space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-3">
                        <span className="truncate text-slate-400">{c.description}</span>
                        <span className="font-mono tabular-nums text-slate-200 shrink-0">+{c.impact}</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div className="h-full bg-sky-500/80" style={{ width: `${widthPct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Technical Inspection Details */}
      <div className="border-b border-slate-800 p-6">
        <h4 className="mb-3 text-sm font-semibold text-slate-100">Technical Inspection Details</h4>
        {report.scanType === 'url' && <UrlDetailsGrid details={report.technicalDetails as UrlTechnicalDetails} />}
        {report.scanType === 'upi' && <UpiDetailsGrid details={report.technicalDetails as UpiTechnicalDetails} />}
        {report.scanType === 'apk' && <ApkDetailsGrid details={report.technicalDetails as ApkTechnicalDetails} />}
      </div>

      {/* Unavailable Checks & Mandatory Safe Disclaimer */}
      <div className="space-y-3 p-6">
        {report.unavailableChecks.length > 0 && (
          <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs text-slate-400">
            <div className="mb-1.5 font-semibold text-slate-300">Checks Unavailable or Skipped During This Scan</div>
            <ul className="list-disc space-y-1 pl-4">
              {report.unavailableChecks.map((note, idx) => (
                <li key={idx}>{note}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="flex items-start gap-2.5 text-xs leading-relaxed text-slate-400">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          <p>{report.safetyDisclaimer}</p>
        </div>
      </div>
    </section>
  );
}

function UrlDetailsGrid({ details }: { details: UrlTechnicalDetails }) {
  const leak = details.permissionLeakAnalysis;
  return (
    <div className="space-y-5 text-xs">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <div className="text-slate-400">Hostname &amp; TLD</div>
          <div className="mt-1 break-all font-mono text-slate-200">{details.hostname}</div>
        </div>
        <div>
          <div className="text-slate-400">Transport Security</div>
          <div className="mt-1 font-mono text-slate-200">{details.isHttps ? 'HTTPS (TLS)' : 'HTTP (Unencrypted)'}</div>
        </div>
        <div>
          <div className="text-slate-400">Domain Age (RDAP)</div>
          <div className="mt-1 font-mono tabular-nums text-slate-200">
            {details.domainAgeDays !== null ? `${details.domainAgeDays} days (${details.domainCreatedAt})` : 'Unavailable'}
          </div>
        </div>
        <div>
          <div className="text-slate-400">Threat Intelligence</div>
          <div className="mt-1 text-slate-200">
            Safe Browsing: {details.safeBrowsingStatus} · VT: {details.virusTotalStatus}
          </div>
        </div>
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="text-slate-400">
            Redirect Chain ({details.redirectChain.length} hop{details.redirectChain.length === 1 ? '' : 's'}) — Not Opened
          </div>
          <div className="mt-1 break-all font-mono text-slate-300">{details.redirectChain.join('  →  ')}</div>
        </div>
      </div>

      {leak && (
        <div className="border-t border-slate-800 pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h5 className="text-sm font-semibold text-slate-100">
              Website Permissions &amp; Exposed Data Types
            </h5>
            <span className="font-mono text-[11px] text-slate-400">
              {leak.inspectionMethod}
              {leak.httpStatus ? ` · HTTP ${leak.httpStatus}` : ''}
              {` · ${leak.inspectedHtmlBytes} bytes`}
              {typeof leak.inspectedScriptsCount === 'number' && leak.inspectedScriptsCount > 0
                ? ` · ${leak.inspectedScriptsCount} external script(s)`
                : ''}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">{leak.summaryNote}</p>

          {leak.exfiltrationEndpoints.length > 0 && (
            <div className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3">
              <div className="font-semibold text-red-300">Detected Outbound Exfiltration / Upload Endpoints</div>
              <div className="mt-1 space-y-1 font-mono text-[11px] text-red-200">
                {leak.exfiltrationEndpoints.map((ep, i) => (
                  <div key={i} className="break-all">
                    {ep}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-[#090D16]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Data / Permission Type</th>
                  <th className="px-4 py-2.5 font-medium">Detection Status</th>
                  <th className="px-4 py-2.5 font-medium">Signals &amp; Leak Vector</th>
                  <th className="px-4 py-2.5 font-medium">Recommended Safeguard</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {leak.exposedDataTypes.map((item) => (
                  <tr key={item.dataType}>
                    <td className="px-4 py-2.5 font-medium text-slate-200 whitespace-nowrap">
                      {item.dataType}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      {item.status === 'DETECTED' ? (
                        <span className="font-mono font-semibold text-red-400">
                          DETECTED ({item.riskLevel.toUpperCase()})
                        </span>
                      ) : item.status === 'UNPROTECTED_HEADER' ? (
                        <span className="font-mono text-amber-300">NO POLICY HEADER</span>
                      ) : (
                        <span className="font-mono text-slate-500">NOT DETECTED</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {item.detectedSignals.length > 0 && (
                        <div className="font-mono text-[11px] text-slate-200">
                          {item.detectedSignals.join(' · ')}
                        </div>
                      )}
                      <div className="mt-0.5 text-slate-400">{item.leakVector}</div>
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">{item.mitigation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function UpiDetailsGrid({ details }: { details: UpiTechnicalDetails }) {
  return (
    <div className="grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
      <div>
        <div className="text-slate-400">UPI Intent Action</div>
        <div className="mt-1 font-mono uppercase text-slate-200">{details.action}</div>
      </div>
      <div>
        <div className="text-slate-400">Payee VPA</div>
        <div className="mt-1 break-all font-mono text-slate-200">{details.payeeVpa ?? 'None'}</div>
      </div>
      <div>
        <div className="text-slate-400">PSP / Bank Handle</div>
        <div className="mt-1 text-slate-200">
          {details.knownPspBrand ?? (details.vpaPsp ? `Unverified (@${details.vpaPsp})` : 'N/A')}
        </div>
      </div>
      <div>
        <div className="text-slate-400">Amount &amp; Signature</div>
        <div className="mt-1 font-mono tabular-nums text-slate-200">
          {details.amount ? `${details.currency ?? 'INR'} ${details.amount}` : 'Unspecified'} ·{' '}
          {details.hasDigitalSignature ? 'Signed' : 'Unsigned'}
        </div>
      </div>
      {details.payeeName && (
        <div>
          <div className="text-slate-400">Payee Name (pn)</div>
          <div className="mt-1 text-slate-200">{details.payeeName}</div>
        </div>
      )}
      {details.transactionNote && (
        <div className="sm:col-span-2">
          <div className="text-slate-400">Transaction Note (tn)</div>
          <div className="mt-1 text-slate-200">{details.transactionNote}</div>
        </div>
      )}
      {details.embeddedUrl && (
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="text-slate-400">Embedded Redirect / Callback URL</div>
          <div className="mt-1 break-all font-mono text-slate-200">{details.embeddedUrl}</div>
        </div>
      )}
    </div>
  );
}

function ApkDetailsGrid({ details }: { details: ApkTechnicalDetails }) {
  return (
    <div className="space-y-4 text-xs">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <div className="text-slate-400">Package Identifier</div>
          <div className="mt-1 break-all font-mono text-slate-200">{details.packageName ?? 'Unknown'}</div>
        </div>
        <div>
          <div className="text-slate-400">Version &amp; SDK Target</div>
          <div className="mt-1 font-mono tabular-nums text-slate-200">
            v{details.versionName ?? '?'} ({details.versionCode ?? '?'}) · Target SDK {details.targetSdkVersion ?? '?'}
          </div>
        </div>
        <div>
          <div className="text-slate-400">Digital Signature</div>
          <div className="mt-1 text-slate-200">
            {details.hasSignature ? details.signatureFiles.join(', ') : 'Missing Certificate'}
          </div>
        </div>
        <div>
          <div className="text-slate-400">File Size &amp; DEX Count</div>
          <div className="mt-1 font-mono tabular-nums text-slate-200">
            {(details.fileSizeBytes / 1024).toFixed(1)} KB · {details.dexCount} DEX file(s)
          </div>
        </div>
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="text-slate-400">SHA-256 Digest</div>
          <div className="mt-1 break-all font-mono text-slate-300">{details.sha256}</div>
        </div>
        <div className="sm:col-span-2 lg:col-span-4">
          <div className="text-slate-400">Quarantine &amp; Retention Policy</div>
          <div className="mt-1 text-slate-300">{details.retentionStatus}</div>
        </div>
      </div>

      {details.permissions.length > 0 && (
        <div className="border-t border-slate-800 pt-3">
          <div className="mb-2 text-slate-400">
            Manifest Permissions ({details.permissions.length} total, {details.dangerousPermissions.length} high-risk)
          </div>
          <div className="grid gap-1.5 font-mono text-[11px] sm:grid-cols-2 lg:grid-cols-3">
            {details.permissions.map((perm) => {
              const isDangerous = details.dangerousPermissions.includes(perm);
              return (
                <div
                  key={perm}
                  className={`truncate ${isDangerous ? 'text-amber-300' : 'text-slate-400'}`}
                  title={perm}
                >
                  {isDangerous ? '▲ ' : '· '}
                  {perm.replace('android.permission.', '')}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

import { ArrowUpRight, FileCode2, Link2, LockKeyhole, MessageSquareWarning, QrCode, Search, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import type { DashboardSummary, DetectionReport, SystemCapabilities } from '../types/security';
import { ClassificationLabel } from './ReportView';

interface OverviewDashboardProps {
  summary: DashboardSummary | null;
  capabilities: SystemCapabilities | null;
  loading: boolean;
  onSelectReport: (report: DetectionReport) => void;
  onNavigate: (tab: 'url' | 'permissions' | 'upi' | 'apk' | 'batch' | 'history' | 'mobile') => void;
  onRunStarterSamples: () => void;
  onQuickScanComplete: (report: DetectionReport) => void;
  runningSamples: boolean;
}

export function OverviewDashboard({
  summary,
  capabilities,
  loading,
  onSelectReport,
  onNavigate,
  onRunStarterSamples,
  onQuickScanComplete,
  runningSamples,
}: OverviewDashboardProps) {
  const [quickInput, setQuickInput] = useState('');
  const [quickLoading, setQuickLoading] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);

  async function handleQuickScan(e: React.FormEvent) {
    e.preventDefault();
    const raw = quickInput.trim();
    if (!raw) return;
    setQuickLoading(true);
    setQuickError(null);

    try {
      const isUpi =
        /^upi:\/\//i.test(raw) ||
        (/^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$/.test(raw) && !raw.includes('/'));

      const endpoint = isUpi ? '/api/scan/upi' : '/api/scan/url';
      const body = isUpi ? { payload: raw } : { url: raw };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Quick scan failed');
      setQuickInput('');
      onQuickScanComplete(data as DetectionReport);
    } catch (err) {
      setQuickError(err instanceof Error ? err.message : 'Unable to complete quick scan');
    } finally {
      setQuickLoading(false);
    }
  }

  if (loading && !summary) {
    return (
      <div className="space-y-6">
        <div className="h-40 animate-pulse rounded-xl border border-slate-800 bg-[#0F1623]" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl border border-slate-800 bg-[#0F1623]" />
          ))}
        </div>
      </div>
    );
  }

  const stats = summary ?? {
    totalScans: 0,
    totalUrlsScanned: 0,
    totalUpiScanned: 0,
    totalApksScanned: 0,
    safeCount: 0,
    suspiciousCount: 0,
    maliciousCount: 0,
    averageRiskScore: 0,
    recentScans: [],
    dailyTrend: [],
    topThreatCategories: [],
  };

  return (
    <div className="space-y-8">
      {/* Quick Verification & System Posture */}
      <section aria-label="Quick URL or UPI Threat Check" className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Quick URL or UPI Verification
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Paste any suspicious website link, <span className="font-mono text-slate-300">upi://</span> payment URI, or VPA ID to inspect before opening or paying.
            </p>
          </div>
          <button
            type="button"
            onClick={onRunStarterSamples}
            disabled={runningSamples}
            className="self-start rounded-lg border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {runningSamples ? 'Running Starter Samples…' : 'Run Starter Samples'}
          </button>
        </div>

        <form onSubmit={handleQuickScan} className="mt-4 flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden="true" />
            <input
              type="text"
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder="Paste URL (https://...) or UPI link (upi://collect?pa=...)"
              className="w-full rounded-lg border border-slate-700 bg-[#090D16] py-2.5 pr-4 pl-10 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={quickLoading || !quickInput.trim()}
            className="inline-flex items-center justify-center rounded-lg bg-sky-500 px-5 py-2.5 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {quickLoading ? 'Analyzing…' : 'Analyze Target'}
          </button>
        </form>

        {quickError && (
          <div className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-300">
            {quickError}
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-4 border-t border-slate-800 pt-4 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate('url')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <Link2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              URL Scanner
            </button>
            <button
              type="button"
              onClick={() => onNavigate('permissions')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <LockKeyhole className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              Data-Leak Guard
            </button>
            <button
              type="button"
              onClick={() => onNavigate('upi')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <QrCode className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              UPI &amp; QR Guard
            </button>
            <button
              type="button"
              onClick={() => onNavigate('apk')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <FileCode2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              APK Analyzer
            </button>
            <button
              type="button"
              onClick={() => onNavigate('batch')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <MessageSquareWarning className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              SMS &amp; Batch
            </button>
          </div>

          {capabilities && (
            <div className="text-[11px] text-slate-400">
              Engines: Static + ML Ensemble (LR &amp; RF) · Gemini:{' '}
              {capabilities.geminiConfigured ? 'Ready' : 'Fallback'} · Safe Browsing:{' '}
              {capabilities.safeBrowsingConfigured ? 'Ready' : 'Unset'} · VirusTotal:{' '}
              {capabilities.virusTotalConfigured ? 'Ready' : 'Unset'}
            </div>
          )}
        </div>
      </section>

      {/* 5-Column KPI Metrics Strip */}
      <section aria-label="Security Scan Summary Metrics">
        <div className="grid grid-cols-2 divide-y divide-slate-800 rounded-xl border border-slate-800 bg-[#0F1623] sm:grid-cols-3 lg:grid-cols-5 lg:divide-x lg:divide-y-0">
          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">URLs Scanned</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-100">
              {stats.totalUrlsScanned}
            </div>
            <div className="mt-1 text-xs text-slate-500">Web &amp; permission checks</div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">UPI Links Scanned</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-100">
              {stats.totalUpiScanned}
            </div>
            <div className="mt-1 text-xs text-slate-500">URIs, VPAs &amp; QR payloads</div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">APKs Analyzed</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-100">
              {stats.totalApksScanned}
            </div>
            <div className="mt-1 text-xs text-slate-500">Static manifest &amp; DEX checks</div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-emerald-400">Safe / Suspicious</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-100">
              <span className="text-emerald-400">{stats.safeCount}</span>
              <span className="mx-1 text-slate-600">/</span>
              <span className="text-amber-300">{stats.suspiciousCount}</span>
            </div>
            <div className="mt-1 text-xs text-slate-500">Safe vs. review needed</div>
          </div>

          <div className="col-span-2 p-5 sm:col-span-1">
            <div className="text-xs font-medium text-red-400">Malicious Detected</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-red-400">
              {stats.maliciousCount}
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Avg risk {stats.averageRiskScore}/100
            </div>
          </div>
        </div>
      </section>

      {/* Analytics + History */}
      {stats.totalScans === 0 ? (
        <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <h3 className="font-display text-base font-semibold text-slate-100">
                No security scans recorded yet
              </h3>
              <p className="text-sm text-slate-400">
                Run the starter test suite or use any scanner module to generate real detection reports and threat statistics.
              </p>
            </div>
            <button
              type="button"
              onClick={onRunStarterSamples}
              disabled={runningSamples}
              className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {runningSamples ? 'Running Starter Samples…' : 'Run Starter Samples'}
            </button>
          </div>
        </section>
      ) : (
        <section className="grid gap-6 lg:grid-cols-12">
          <div className="rounded-xl border border-slate-800 bg-[#0F1623] p-6 lg:col-span-4">
            <div className="border-b border-slate-800 pb-3.5">
              <h3 className="font-display text-base font-semibold text-slate-100">
                Threat Breakdown
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Distribution across {stats.totalScans} scan{stats.totalScans === 1 ? '' : 's'}
              </p>
            </div>
            <div className="mt-5 flex items-center justify-around gap-4">
              <ClassificationDonutSvg
                safe={stats.safeCount}
                suspicious={stats.suspiciousCount}
                malicious={stats.maliciousCount}
                total={stats.totalScans}
              />
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-4">
                  <span className="inline-flex items-center gap-2 text-slate-300">
                    <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" aria-hidden="true" />
                    Safe
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-emerald-400">{stats.safeCount}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="inline-flex items-center gap-2 text-slate-300">
                    <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" aria-hidden="true" />
                    Suspicious
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-amber-300">{stats.suspiciousCount}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="inline-flex items-center gap-2 text-slate-300">
                    <span className="h-2.5 w-2.5 rounded-sm bg-red-500" aria-hidden="true" />
                    Malicious
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-red-400">{stats.maliciousCount}</span>
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0F1623] p-6 lg:col-span-4">
            <div className="border-b border-slate-800 pb-3.5">
              <h3 className="font-display text-base font-semibold text-slate-100">
                Daily Scan Volume
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Classification counts by date
              </p>
            </div>
            <div className="mt-4">
              <DailyTrendSvg data={stats.dailyTrend} />
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0F1623] p-6 lg:col-span-4">
            <div className="border-b border-slate-800 pb-3.5">
              <h3 className="font-display text-base font-semibold text-slate-100">
                Top Threat Indicators
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Most frequent findings
              </p>
            </div>

            {stats.topThreatCategories.length === 0 ? (
              <div className="flex items-center gap-2 py-8 text-sm text-slate-400">
                <ShieldAlert className="h-4 w-4 text-slate-500" aria-hidden="true" />
                <span>No threat triggers logged yet.</span>
              </div>
            ) : (
              <ul className="mt-2 divide-y divide-slate-800">
                {stats.topThreatCategories.map((item) => (
                  <li key={item.label} className="flex items-center justify-between gap-3 py-2.5 text-xs">
                    <span className="truncate text-slate-300" title={item.label}>
                      {item.label}
                    </span>
                    <span className="font-mono font-semibold tabular-nums text-sky-400">
                      {item.count}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {stats.recentScans.length > 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0F1623]">
          <div className="flex items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-100">
                Recent Security Scans
              </h3>
              <p className="text-xs text-slate-400">Click any row to inspect the full detection report</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap shrink-0"
            >
              View All History
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Module</th>
                  <th className="px-6 py-3 font-medium">Target</th>
                  <th className="px-6 py-3 font-medium">Classification</th>
                  <th className="px-6 py-3 text-right font-medium">Risk Score</th>
                  <th className="px-6 py-3 text-right font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {stats.recentScans.slice(0, 8).map((scan) => (
                  <tr
                    key={scan.id}
                    onClick={() => onSelectReport(scan)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="px-6 py-3.5 font-mono text-xs uppercase text-slate-400 whitespace-nowrap">
                      {scan.scanType}
                    </td>
                    <td className="max-w-xs truncate px-6 py-3.5 font-mono text-xs text-sky-300">
                      {scan.targetName}
                    </td>
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <ClassificationLabel classification={scan.classification} />
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs font-semibold tabular-nums text-slate-200 whitespace-nowrap">
                      {scan.riskScore}/100
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(scan.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

function ClassificationDonutSvg({
  safe,
  suspicious,
  malicious,
  total,
}: {
  safe: number;
  suspicious: number;
  malicious: number;
  total: number;
}) {
  const size = 120;
  const strokeWidth = 14;
  const r = (size - strokeWidth) / 2;
  const c = 2 * Math.PI * r;
  const denom = Math.max(safe + suspicious + malicious, 1);

  const safeLen = (safe / denom) * c;
  const suspLen = (suspicious / denom) * c;
  const malLen = (malicious / denom) * c;

  return (
    <div className="relative flex items-center justify-center shrink-0">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#1E293B" strokeWidth={strokeWidth} />
        {safeLen > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke="#10B981"
            strokeWidth={strokeWidth}
            strokeDasharray={`${safeLen} ${c}`}
            strokeDashoffset={0}
          />
        )}
        {suspLen > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke="#F59E0B"
            strokeWidth={strokeWidth}
            strokeDasharray={`${suspLen} ${c}`}
            strokeDashoffset={-safeLen}
          />
        )}
        {malLen > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke="#EF4444"
            strokeWidth={strokeWidth}
            strokeDasharray={`${malLen} ${c}`}
            strokeDashoffset={-(safeLen + suspLen)}
          />
        )}
      </svg>
      <div className="absolute text-center">
        <div className="font-mono text-xl font-bold tabular-nums text-slate-100">{total}</div>
        <div className="text-[10px] text-slate-400">SCANS</div>
      </div>
    </div>
  );
}

function DailyTrendSvg({
  data,
}: {
  data: Array<{ date: string; safe: number; suspicious: number; malicious: number }>;
}) {
  if (data.length === 0) {
    return <div className="py-6 text-xs text-slate-500">No daily series data yet.</div>;
  }

  const maxTotal = Math.max(
    ...data.map((d) => d.safe + d.suspicious + d.malicious),
    1,
  );
  const chartHeight = 140;

  return (
    <div className="flex items-end gap-3 pt-2">
      {data.map((day) => {
        const total = day.safe + day.suspicious + day.malicious;
        const barTotalH = Math.max(10, Math.round((total / maxTotal) * chartHeight));
        const safeH = Math.round((day.safe / Math.max(total, 1)) * barTotalH);
        const suspH = Math.round((day.suspicious / Math.max(total, 1)) * barTotalH);
        const malH = Math.max(0, barTotalH - safeH - suspH);

        return (
          <div key={day.date} className="flex flex-1 flex-col items-center gap-1.5">
            <div className="font-mono text-[11px] tabular-nums text-slate-400">{total}</div>
            <div
              className="flex w-full max-w-[36px] flex-col justify-end overflow-hidden rounded-sm bg-slate-800/60"
              style={{ height: `${chartHeight}px` }}
              title={`${day.date}: ${day.safe} safe, ${day.suspicious} suspicious, ${day.malicious} malicious`}
            >
              {malH > 0 && <div className="w-full bg-red-500" style={{ height: `${malH}px` }} />}
              {suspH > 0 && <div className="w-full bg-amber-500" style={{ height: `${suspH}px` }} />}
              {safeH > 0 && <div className="w-full bg-emerald-500" style={{ height: `${safeH}px` }} />}
            </div>
            <div className="font-mono text-[10px] tabular-nums text-slate-500">
              {day.date.slice(5)}
            </div>
          </div>
        );
      })}
    </div>
  );
}

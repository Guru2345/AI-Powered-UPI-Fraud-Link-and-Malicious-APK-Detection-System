import { Download, Search, Trash2 } from 'lucide-react';
import { useState } from 'react';
import type { DetectionReport, ScanType, SecurityClassification } from '../types/security';
import { ClassificationLabel } from './ReportView';

interface ScanHistoryViewProps {
  scans: DetectionReport[];
  loading: boolean;
  onSelectReport: (report: DetectionReport) => void;
  onDeleteScan: (id: string) => void;
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function ScanHistoryView({ scans, loading, onSelectReport, onDeleteScan }: ScanHistoryViewProps) {
  const [typeFilter, setTypeFilter] = useState<'all' | ScanType>('all');
  const [classFilter, setClassFilter] = useState<'all' | SecurityClassification>('all');
  const [query, setQuery] = useState('');

  const filtered = scans.filter((s) => {
    if (typeFilter !== 'all' && s.scanType !== typeFilter) return false;
    if (classFilter !== 'all' && s.classification !== classFilter) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      return (
        s.targetName.toLowerCase().includes(q) ||
        s.normalizedTarget.toLowerCase().includes(q) ||
        s.suspiciousIndicators.some((i) => i.toLowerCase().includes(q))
      );
    }
    return true;
  });

  function handleExportCsv() {
    const headers = ['ID', 'Type', 'Target', 'Classification', 'RiskScore', 'TopIndicator', 'Timestamp'];
    const rows = filtered.map((s) => [
      escapeCsvCell(s.id),
      escapeCsvCell(s.scanType.toUpperCase()),
      escapeCsvCell(s.targetName),
      escapeCsvCell(s.classification),
      escapeCsvCell(s.riskScore),
      escapeCsvCell(s.suspiciousIndicators[0] ?? 'None'),
      escapeCsvCell(s.createdAt),
    ]);
    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan-history-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0F1623]">
      <div className="flex flex-col gap-4 border-b border-slate-800 p-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Security Scan History
          </h2>
          <p className="text-xs text-slate-400">
            Persisted SQLite audit trail ({filtered.length} matching records)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" aria-hidden="true" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter URL, package, or indicator"
              className="rounded-lg border border-slate-700 bg-[#090D16] py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-1 rounded-lg bg-[#090D16] p-1">
            {(['all', 'url', 'upi', 'apk'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTypeFilter(t)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium uppercase transition-colors whitespace-nowrap shrink-0 ${
                  typeFilter === t ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {t}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 rounded-lg bg-[#090D16] p-1">
            {(['all', 'SAFE', 'SUSPICIOUS', 'MALICIOUS'] as const).map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setClassFilter(c)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  classFilter === c ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {c === 'all' ? 'All Verdicts' : c}
              </button>
            ))}
          </div>

          {filtered.length > 0 && (
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export CSV
            </button>
          )}
        </div>
      </div>

      {loading ? (
        <div className="space-y-3 p-6">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-11 animate-pulse rounded-lg bg-slate-800/50" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <div className="p-10 text-center text-sm text-slate-400">
          No scan records match the active filters.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs text-slate-400">
              <tr>
                <th className="px-6 py-3 font-medium">Type</th>
                <th className="px-6 py-3 font-medium">Scanned Target</th>
                <th className="px-6 py-3 font-medium">Verdict</th>
                <th className="px-6 py-3 text-right font-medium">Score</th>
                <th className="px-6 py-3 font-medium">Top Indicator</th>
                <th className="px-6 py-3 text-right font-medium">Timestamp</th>
                <th className="px-6 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.map((scan) => (
                <tr key={scan.id} className="transition-colors hover:bg-slate-800/40">
                  <td className="px-6 py-3.5 font-mono text-xs uppercase text-slate-400 whitespace-nowrap">
                    {scan.scanType}
                  </td>
                  <td
                    onClick={() => onSelectReport(scan)}
                    className="max-w-[260px] cursor-pointer truncate px-6 py-3.5 font-mono text-xs text-sky-300 hover:underline"
                    title={scan.targetName}
                  >
                    {scan.targetName}
                  </td>
                  <td className="px-6 py-3.5 whitespace-nowrap">
                    <ClassificationLabel classification={scan.classification} />
                  </td>
                  <td className="px-6 py-3.5 text-right font-mono text-xs font-semibold tabular-nums text-slate-200 whitespace-nowrap">
                    {scan.riskScore}/100
                  </td>
                  <td className="max-w-[240px] truncate px-6 py-3.5 text-xs text-slate-400">
                    {scan.suspiciousIndicators[0] ?? 'No suspicious triggers'}
                  </td>
                  <td className="px-6 py-3.5 text-right font-mono text-xs tabular-nums text-slate-400 whitespace-nowrap">
                    {new Date(scan.createdAt).toLocaleString([], {
                      month: 'short',
                      day: 'numeric',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </td>
                  <td className="px-6 py-3.5 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onDeleteScan(scan.id)}
                      aria-label={`Delete scan ${scan.targetName}`}
                      className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-slate-800 hover:text-red-400"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

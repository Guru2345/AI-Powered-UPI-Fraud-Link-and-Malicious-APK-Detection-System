import { ListChecks, MessageSquareWarning, Search } from 'lucide-react';
import { useState } from 'react';
import smsBatchExamples from '../presets/sms-batch-examples.json';
import type { BatchScanResponse, DetectionReport } from '../types/security';
import { ClassificationLabel, ReportView } from './ReportView';

interface BatchAndMessageViewProps {
  onScanComplete: () => void;
}

export function BatchAndMessageView({ onScanComplete }: BatchAndMessageViewProps) {
  const [mode, setMode] = useState<'message' | 'batch'>('message');
  const [textInput, setTextInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<BatchScanResponse | null>(null);
  const [inspectedReport, setInspectedReport] = useState<DetectionReport | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!textInput.trim()) {
      setError(mode === 'message' ? 'Paste an SMS or WhatsApp message first.' : 'Enter at least one URL or UPI target.');
      return;
    }

    setLoading(true);
    setError(null);
    setInspectedReport(null);

    try {
      const endpoint = mode === 'message' ? '/api/scan/extract-message' : '/api/scan/batch';
      const payload =
        mode === 'message'
          ? { message: textInput }
          : {
              targets: textInput
                .split(/\r?\n/)
                .map((l) => l.trim())
                .filter(Boolean),
            };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Scan failed');
      const parsed = data as BatchScanResponse;
      setResults(parsed);
      if (parsed.reports.length === 1) {
        setInspectedReport(parsed.reports[0]);
      }
      onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to process scan request');
    } finally {
      setLoading(false);
    }
  }

  const maliciousCount = results?.reports.filter((r) => r.classification === 'MALICIOUS').length ?? 0;
  const suspiciousCount = results?.reports.filter((r) => r.classification === 'SUSPICIOUS').length ?? 0;
  const safeCount = results?.reports.filter((r) => r.classification === 'SAFE').length ?? 0;

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              SMS Scam Extractor &amp; Batch Link Analyzer
            </h2>
            <p className="mt-0.5 text-sm text-slate-400">
              Extract embedded links and UPI handles from suspicious messages or inspect up to 15 targets in a single run.
            </p>
          </div>

          <div className="flex items-center gap-1 self-start rounded-lg bg-[#090D16] p-1">
            <button
              type="button"
              onClick={() => {
                setMode('message');
                setError(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                mode === 'message' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <MessageSquareWarning className="h-3.5 w-3.5" aria-hidden="true" />
              SMS / Message Extractor
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('batch');
                setError(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                mode === 'batch' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ListChecks className="h-3.5 w-3.5" aria-hidden="true" />
              Batch List (Up to 15)
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-3">
          <textarea
            rows={5}
            value={textInput}
            onChange={(e) => setTextInput(e.target.value)}
            placeholder={
              mode === 'message'
                ? 'Paste full SMS or WhatsApp message here (e.g. "Dear user, your SBI KYC is pending. Visit http://sbi-kyc-update.xyz/verify or approve upi://collect?pa=sbi.kyc@axl&am=1")'
                : 'Enter one URL, upi:// link, or UPI ID per line (max 15)'
            }
            className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>Predefined samples:</span>
              {mode === 'message'
                ? smsBatchExamples.messages.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setTextInput(item.message)}
                      className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 font-mono text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
                    >
                      {item.label}
                    </button>
                  ))
                : smsBatchExamples.batches.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setTextInput(item.targets.join('\n'))}
                      className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 font-mono text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
                    >
                      {item.label}
                    </button>
                  ))}
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-5 py-2 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Search className="h-4 w-4" aria-hidden="true" />
              {loading
                ? 'Scanning Extracted Targets…'
                : mode === 'message'
                  ? 'Extract & Scan Message'
                  : 'Run Batch Scan'}
            </button>
          </div>
        </form>

        {error && (
          <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </section>

      {results && (
        <section className="rounded-xl border border-slate-800 bg-[#0F1623]">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-100">
                Batch Inspection Summary ({results.reports.length} target{results.reports.length === 1 ? '' : 's'})
              </h3>
              <p className="text-xs text-slate-400">
                Select any row below to inspect its full detection report
              </p>
            </div>
            <div className="flex items-center gap-4 font-mono text-xs tabular-nums">
              <span className="text-red-400">{maliciousCount} Malicious</span>
              <span className="text-amber-300">{suspiciousCount} Suspicious</span>
              <span className="text-emerald-400">{safeCount} Safe</span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Type</th>
                  <th className="px-6 py-3 font-medium">Extracted Target</th>
                  <th className="px-6 py-3 font-medium">Classification</th>
                  <th className="px-6 py-3 text-right font-medium">Risk Score</th>
                  <th className="px-6 py-3 font-medium">Primary Finding</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {results.reports.map((rep) => (
                  <tr
                    key={rep.id}
                    onClick={() => setInspectedReport(rep)}
                    className={`cursor-pointer transition-colors hover:bg-slate-800/40 ${
                      inspectedReport?.id === rep.id ? 'bg-slate-800/60' : ''
                    }`}
                  >
                    <td className="px-6 py-3.5 font-mono text-xs uppercase text-slate-400 whitespace-nowrap">
                      {rep.scanType}
                    </td>
                    <td className="max-w-xs truncate px-6 py-3.5 font-mono text-xs text-sky-300">
                      {rep.targetName}
                    </td>
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <ClassificationLabel classification={rep.classification} />
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs font-semibold tabular-nums text-slate-200 whitespace-nowrap">
                      {rep.riskScore}/100
                    </td>
                    <td className="max-w-xs truncate px-6 py-3.5 text-xs text-slate-400">
                      {rep.detectedIssues[0]?.title ?? 'No explicit threat detected'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {results.errors.length > 0 && (
            <div className="border-t border-slate-800 px-6 py-4 text-xs text-amber-300">
              {results.errors.map((err, i) => (
                <div key={i}>
                  Skipped "{err.target}": {err.error}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {inspectedReport && (
        <ReportView report={inspectedReport} onClose={() => setInspectedReport(null)} />
      )}
    </div>
  );
}

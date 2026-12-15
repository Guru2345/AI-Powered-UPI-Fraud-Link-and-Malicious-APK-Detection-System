import { LockKeyhole, Search, ShieldAlert, ShieldCheck, ShieldX } from 'lucide-react';
import { useState } from 'react';
import permissionLeakExamples from '../presets/permission-leak-examples.json';
import type { DetectionReport, UrlTechnicalDetails } from '../types/security';
import { ReportView } from './ReportView';

interface PermissionLeakViewProps {
  onScanComplete: (report: DetectionReport) => void;
}

export function PermissionLeakView({ onScanComplete }: PermissionLeakViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [htmlSnippet, setHtmlSnippet] = useState('');
  const [showHtmlInput, setShowHtmlInput] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DetectionReport | null>(null);

  async function runInspection(payload: { url?: string; htmlSnippet?: string; useLeakDemo?: boolean }) {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/scan/url-permissions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Permission & data-leak inspection failed');
      const parsed = data as DetectionReport;
      setReport(parsed);
      onScanComplete(parsed);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to inspect link permissions');
    } finally {
      setLoading(false);
    }
  }

  const leakDetails =
    report?.scanType === 'url'
      ? (report.technicalDetails as UrlTechnicalDetails).permissionLeakAnalysis
      : undefined;

  const detectedLeaks = leakDetails?.exposedDataTypes.filter((d) => d.status === 'DETECTED') ?? [];

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="max-w-3xl space-y-2">
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Link Permission &amp; Data-Leak Guard
          </h2>
          <p className="text-sm leading-relaxed text-slate-400">
            Passively inspects unwanted links and page code before you open them to identify which device data types—such as Photo Gallery / Storage, Camera, Microphone, GPS Location, Clipboard (OTPs/UPI IDs), Contacts, or Payment Forms—the website attempts to access or exfiltrate, without executing any scripts.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            const hasUrl = urlInput.trim().length > 0;
            const hasHtml = showHtmlInput && htmlSnippet.trim().length > 0;
            if (!hasUrl && !hasHtml) {
              setError('Enter a website URL or paste an HTML/JS snippet to inspect.');
              return;
            }
            void runInspection({
              url: hasUrl ? urlInput.trim() : undefined,
              htmlSnippet: hasHtml ? htmlSnippet : undefined,
            });
          }}
          className="mt-5 space-y-3"
        >
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <LockKeyhole className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden="true" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="Paste website URL to inspect permissions & data-leak vectors (e.g. https://example.com)"
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] py-2.5 pr-4 pl-10 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-sky-500 px-5 py-2.5 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Search className="h-4 w-4" aria-hidden="true" />
              {loading ? 'Inspecting Link…' : 'Inspect Data Permissions'}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => setShowHtmlInput((prev) => !prev)}
                className="rounded-md border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                {showHtmlInput ? 'Hide HTML / Script Snippet Input' : 'Paste Page HTML / Script Snippet'}
              </button>
              {permissionLeakExamples.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  disabled={loading}
                  title={preset.description}
                  onClick={() => {
                    setShowHtmlInput(true);
                    setUrlInput(preset.url);
                    setHtmlSnippet(preset.htmlSnippet);
                    void runInspection({
                      url: preset.url,
                      htmlSnippet: preset.htmlSnippet,
                    });
                  }}
                  className="rounded-md border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-slate-300 hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {preset.label}
                </button>
              ))}
              <button
                type="button"
                disabled={loading}
                onClick={() => void runInspection({ useLeakDemo: true })}
                className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-medium text-amber-300 hover:bg-amber-500/20 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                Run Full Device Data-Leak Simulation
              </button>
            </div>
          </div>

          {showHtmlInput && (
            <textarea
              rows={5}
              value={htmlSnippet}
              onChange={(e) => setHtmlSnippet(e.target.value)}
              placeholder='Paste HTML/script snippet (e.g. <input type="file" accept="image/*" multiple> or navigator.geolocation.getCurrentPosition(...))'
              className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          )}
        </form>

        <div className="mt-5 flex items-start gap-2.5 border-t border-slate-800 pt-4 text-xs leading-relaxed text-slate-400">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          <p>
            Modern browsers require explicit user approval before sharing Camera, Microphone, GPS, or Gallery files—unless a user taps Allow by mistake, a site previously received persistent permissions, or an insecure mobile WebView auto-grants permissions. If a live site uses anti-bot protection (HTTP 403/429), paste its source snippet above to inspect its exact scripts.
          </p>
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </section>

      {/* Immediate Device Data-Type Access Matrix */}
      {leakDetails && (
        <section aria-label="Device Data Access Summary" className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-100">
                Exposed Device Data &amp; Permission Summary ({detectedLeaks.length} Active Vector{detectedLeaks.length === 1 ? '' : 's'})
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">{leakDetails.summaryNote}</p>
            </div>
            <div className="font-mono text-xs text-slate-400">
              {leakDetails.inspectionMethod}
              {leakDetails.httpStatus ? ` · HTTP ${leakDetails.httpStatus}` : ''}
              {` · ${leakDetails.inspectedHtmlBytes} bytes`}
              {typeof leakDetails.inspectedScriptsCount === 'number' && leakDetails.inspectedScriptsCount > 0
                ? ` · ${leakDetails.inspectedScriptsCount} script(s)`
                : ''}
            </div>
          </div>

          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {leakDetails.exposedDataTypes.map((item) => {
              const isDetected = item.status === 'DETECTED';
              const isHeaderWarn = item.status === 'UNPROTECTED_HEADER';
              return (
                <div
                  key={item.dataType}
                  className={`rounded-lg border p-3.5 ${
                    isDetected
                      ? 'border-red-500/40 bg-red-500/10'
                      : isHeaderWarn
                        ? 'border-amber-500/30 bg-[#090D16]'
                        : 'border-slate-800 bg-[#090D16]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">{item.dataType}</span>
                    {isDetected ? (
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-red-400">
                        <ShieldX className="h-3.5 w-3.5" aria-hidden="true" />
                        DETECTED
                      </span>
                    ) : isHeaderWarn ? (
                      <span className="font-mono text-[11px] text-amber-300">UNPROTECTED</span>
                    ) : (
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-400">
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        CLEAR
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                    {isDetected ? item.detectedSignals[0] : item.leakVector}
                  </p>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {report && <ReportView report={report} />}
    </div>
  );
}

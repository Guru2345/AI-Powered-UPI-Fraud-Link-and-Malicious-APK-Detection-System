import jsQR from 'jsqr';
import { FileCode2, Link2, QrCode, Search, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import apkExamples from '../presets/apk-examples.json';
import upiExamples from '../presets/upi-examples.json';
import urlExamples from '../presets/url-examples.json';
import type { DetectionReport } from '../types/security';
import { ReportView } from './ReportView';

interface ScannerProps {
  onScanComplete: (report: DetectionReport) => void;
  initialSharedUrl?: string;
}

export function UrlScannerView({ onScanComplete, initialSharedUrl = '' }: ScannerProps) {
  const [urlInput, setUrlInput] = useState(initialSharedUrl);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DetectionReport | null>(null);

  async function runScan(target: string) {
    if (!target.trim()) {
      setError('Enter a URL to inspect.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: target.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'URL scan failed');
      setReport(data as DetectionReport);
      onScanComplete(data as DetectionReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze URL');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="max-w-3xl space-y-2">
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Suspicious URL &amp; Phishing Link Analyzer
          </h2>
          <p className="text-sm text-slate-400">
            Inspects URL structure, brand impersonation (PhonePe, Google Pay, Paytm, banking portals), HTTPS encryption, redirect destinations, domain registration age, and threat feeds without opening the link.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runScan(urlInput);
          }}
          className="mt-5 flex flex-col gap-3 sm:flex-row"
        >
          <div className="relative flex-1">
            <Link2 className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden="true" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste suspicious link (e.g. http://phonepe-kyc-verify.xyz/claim)"
              className="w-full rounded-lg border border-slate-700 bg-[#090D16] py-2.5 pr-4 pl-10 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-sky-500 px-5 py-2.5 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Search className="h-4 w-4" aria-hidden="true" />
            {loading ? 'Analyzing URL…' : 'Analyze Link'}
          </button>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Predefined URL test vectors:</span>
          {urlExamples.map((preset) => (
            <button
              key={preset.id}
              type="button"
              title={preset.description}
              onClick={() => {
                setUrlInput(preset.url);
                void runScan(preset.url);
              }}
              className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 font-mono text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </section>

      {report && <ReportView report={report} />}
    </div>
  );
}

export function UpiScannerView({ onScanComplete }: { onScanComplete: (report: DetectionReport) => void }) {
  const [payloadInput, setPayloadInput] = useState('');
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DetectionReport | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  async function runUpiScan(payload: string) {
    if (!payload.trim()) {
      setError('Provide a UPI link, QR string, or VPA handle.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/scan/upi', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: payload.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'UPI analysis failed');
      setReport(data as DetectionReport);
      onScanComplete(data as DetectionReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze UPI payload');
    } finally {
      setLoading(false);
    }
  }

  function handleQrImageSelect(file: File) {
    setError(null);
    setQrStatus('Decoding QR image locally…');
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          setQrStatus(null);
          setError('Could not initialize canvas for QR decoding.');
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imageData.data, imageData.width, imageData.height);
        if (!decoded?.data) {
          setQrStatus(null);
          setError('No readable QR code found in the selected image.');
          return;
        }
        setQrStatus(`Decoded QR payload (${decoded.data.length} chars)`);
        setPayloadInput(decoded.data);
        void runUpiScan(decoded.data);
      };
      img.onerror = () => {
        setQrStatus(null);
        setError('Unable to read image file.');
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="max-w-3xl space-y-2">
          <h2 className="font-display text-lg font-semibold text-slate-100">
            UPI Payment Link &amp; QR Fraud Guard
          </h2>
          <p className="text-sm text-slate-400">
            Validates UPI VPA handles, flags deceptive collect/mandate requests disguised as cashback or refunds, inspects embedded redirect URLs, and never initiates or authorizes any UPI transaction.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runUpiScan(payloadInput);
          }}
          className="mt-5 space-y-3"
        >
          <textarea
            rows={3}
            value={payloadInput}
            onChange={(e) => setPayloadInput(e.target.value)}
            placeholder="Paste upi://pay?pa=... or upi://collect?pa=... link, or a UPI ID like support.kyc@unknownpsp"
            className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) handleQrImageSelect(file);
                }}
              />
              <button
                type="button"
                onClick={() => fileRef.current?.click()}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                <QrCode className="h-4 w-4" aria-hidden="true" />
                Decode QR Image
              </button>
              {qrStatus && <span className="text-xs text-sky-400">{qrStatus}</span>}
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-5 py-2 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {loading ? 'Inspecting UPI…' : 'Check UPI Safety'}
            </button>
          </div>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Predefined UPI test vectors:</span>
          {upiExamples.map((preset) => (
            <button
              key={preset.id}
              type="button"
              title={preset.description}
              onClick={() => {
                setPayloadInput(preset.payload);
                void runUpiScan(preset.payload);
              }}
              className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 font-mono text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </section>

      {report && <ReportView report={report} />}
    </div>
  );
}

export function ApkScannerView({ onScanComplete }: { onScanComplete: (report: DetectionReport) => void }) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DetectionReport | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  async function uploadAndScan(file: File) {
    if (file.size > 50 * 1024 * 1024) {
      setError('File exceeds the 50 MB upload limit.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append('apk', file);
      const res = await fetch('/api/scan/apk', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'APK analysis failed');
      setReport(data as DetectionReport);
      onScanComplete(data as DetectionReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze APK file');
    } finally {
      setLoading(false);
    }
  }

  async function runSyntheticFixture(variant: string) {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/scan/apk-sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ variant }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Synthetic APK scan failed');
      setReport(data as DetectionReport);
      onScanComplete(data as DetectionReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run synthetic APK fixture');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="max-w-3xl space-y-2">
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Static Malicious APK Inspector
          </h2>
          <p className="text-sm text-slate-400">
            Performs safe, non-executing static inspection of binary AndroidManifest.xml, dangerous permission combinations (SMS OTP theft, Accessibility overlays), DEX bytecode strings, digital signatures, and SHA-256 hashes. Uploaded files are quarantined and deleted immediately after analysis.
          </p>
        </div>

        <div
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const f = e.dataTransfer.files?.[0];
            if (f) {
              setSelectedFile(f);
              void uploadAndScan(f);
            }
          }}
          className="mt-5 flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-[#090D16] px-6 py-10 text-center"
        >
          <FileCode2 className="h-8 w-8 text-sky-400" aria-hidden="true" />
          <p className="mt-3 text-sm font-medium text-slate-200">
            {selectedFile ? `${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)` : 'Drop an Android .apk package here'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Maximum 50 MB · Never executed or installed · Immediate retention purge
          </p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".apk,application/vnd.android.package-archive"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) {
                setSelectedFile(f);
                void uploadAndScan(f);
              }
            }}
          />
          <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              disabled={loading}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-medium text-slate-950 transition-colors hover:bg-sky-400 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              {loading ? 'Analyzing APK…' : 'Select APK File'}
            </button>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Synthetic binary APK test fixtures (parsed via live AXML engine):</span>
          {apkExamples.map((preset) => (
            <button
              key={preset.id}
              type="button"
              disabled={loading}
              title={preset.description}
              onClick={() => void runSyntheticFixture(preset.id)}
              className="rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 font-mono text-slate-300 hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </section>

      {report && <ReportView report={report} />}
    </div>
  );
}

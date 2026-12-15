import {
  FileCode2,
  History,
  LayoutDashboard,
  Link2,
  LockKeyhole,
  Menu,
  MessageSquareWarning,
  QrCode,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { AndroidAndDocsView } from './components/AndroidAndDocsView';
import { BatchAndMessageView } from './components/BatchAndMessageView';
import { OverviewDashboard } from './components/OverviewDashboard';
import { PermissionLeakView } from './components/PermissionLeakView';
import { ReportView } from './components/ReportView';
import { ScanHistoryView } from './components/ScanHistoryView';
import { ApkScannerView, UpiScannerView, UrlScannerView } from './components/Scanners';
import type { DashboardSummary, DetectionReport, SystemCapabilities } from './types/security';

type ActiveTab = 'overview' | 'url' | 'permissions' | 'upi' | 'apk' | 'batch' | 'history' | 'mobile';

const NAV_ITEMS: Array<{ id: ActiveTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'url', label: 'URL Scanner', icon: Link2 },
  { id: 'permissions', label: 'Data-Leak Guard', icon: LockKeyhole },
  { id: 'upi', label: 'UPI & QR Guard', icon: QrCode },
  { id: 'apk', label: 'APK Analyzer', icon: FileCode2 },
  { id: 'batch', label: 'SMS & Batch', icon: MessageSquareWarning },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'mobile', label: 'Android & Docs', icon: Smartphone },
];

export default function App() {
  const initialShared = new URLSearchParams(window.location.search).get('sharedUrl') ?? '';
  const [activeTab, setActiveTab] = useState<ActiveTab>(initialShared ? 'url' : 'overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [allScans, setAllScans] = useState<DetectionReport[]>([]);
  const [loadingData, setLoadingData] = useState(true);
  const [selectedReport, setSelectedReport] = useState<DetectionReport | null>(null);
  const [runningSamples, setRunningSamples] = useState(false);

  const refreshData = useCallback(async () => {
    setLoadingData(true);
    try {
      const [dashRes, scansRes, healthRes] = await Promise.all([
        fetch('/api/dashboard'),
        fetch('/api/scans?limit=150'),
        fetch('/api/health'),
      ]);
      if (dashRes.ok) {
        setSummary((await dashRes.json()) as DashboardSummary);
      }
      if (scansRes.ok) {
        const scansJson = (await scansRes.json()) as { scans: DetectionReport[] };
        setAllScans(scansJson.scans);
      }
      if (healthRes.ok) {
        const healthJson = (await healthRes.json()) as { capabilities: SystemCapabilities };
        setCapabilities(healthJson.capabilities);
      }
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  function handleScanComplete(_report?: DetectionReport) {
    void refreshData();
  }

  async function handleDeleteScan(id: string) {
    const res = await fetch(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      if (selectedReport?.id === id) setSelectedReport(null);
      void refreshData();
    }
  }

  async function handleRunStarterSamples() {
    setRunningSamples(true);
    try {
      await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'http://phonepe-kyc-reward.xyz/verify?action=update' }),
      });
      await fetch('/api/scan/upi', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          payload:
            'upi://collect?pa=phonepe.refunddesk@axl&pn=PhonePe%20Cashback&am=4999&cu=INR&tn=Approve%20PIN%20to%20receive%20refund',
        }),
      });
      await fetch('/api/scan/apk-sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ variant: 'suspicious' }),
      });
      await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://www.npci.org.in/' }),
      });
      await refreshData();
    } finally {
      setRunningSamples(false);
    }
  }

  const activeNavTitle = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Overview';

  return (
    <div className="flex min-h-screen bg-[#090D16] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-[#0B101B] lg:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-6 py-5">
          <ShieldCheck className="h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
          <span className="font-display text-base font-semibold tracking-tight text-slate-100 whitespace-nowrap">
            PayGuard Sentinel
          </span>
        </div>

        <nav aria-label="Primary Sidebar Navigation" className="flex-1 space-y-1 px-3 py-5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setSelectedReport(null);
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-slate-800/80 text-slate-100'
                    : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-200'
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-sky-400' : 'text-slate-500'}`} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 px-5 py-4 text-xs leading-relaxed text-slate-500">
          AI-Powered UPI Fraud Link &amp; Malicious APK Detection System
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0B101B]">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <span className="font-display text-base font-semibold text-slate-100">PayGuard Sentinel</span>
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-md p-1.5 text-slate-400 hover:text-slate-100"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <nav className="space-y-1 p-3">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setSelectedReport(null);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium whitespace-nowrap ${
                      isActive ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar Contract: Breadcrumb on left — Primary action on right */}
        <header className="flex items-center justify-between gap-8 border-b border-slate-800 bg-[#0B101B]/90 px-6 py-4">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden text-slate-400 sm:inline whitespace-nowrap">Security Platform</span>
              <span className="hidden text-slate-600 sm:inline" aria-hidden="true">/</span>
              <h1 className="truncate font-display text-base font-semibold text-slate-100">
                {activeNavTitle}
              </h1>
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              setSelectedReport(null);
              setActiveTab('url');
            }}
            className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-sky-400 whitespace-nowrap shrink-0"
          >
            New Security Scan
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 space-y-6 p-6 lg:p-8">
          {selectedReport && (
            <ReportView report={selectedReport} onClose={() => setSelectedReport(null)} />
          )}

          {activeTab === 'overview' && (
            <OverviewDashboard
              summary={summary}
              capabilities={capabilities}
              loading={loadingData}
              onSelectReport={(report) => setSelectedReport(report)}
              onNavigate={(tab) => {
                setSelectedReport(null);
                setActiveTab(tab);
              }}
              onRunStarterSamples={() => void handleRunStarterSamples()}
              onQuickScanComplete={(report) => {
                setSelectedReport(report);
                void refreshData();
              }}
              runningSamples={runningSamples}
            />
          )}

          {activeTab === 'url' && (
            <UrlScannerView
              onScanComplete={handleScanComplete}
              initialSharedUrl={initialShared}
            />
          )}

          {activeTab === 'permissions' && <PermissionLeakView onScanComplete={handleScanComplete} />}

          {activeTab === 'upi' && <UpiScannerView onScanComplete={handleScanComplete} />}

          {activeTab === 'apk' && <ApkScannerView onScanComplete={handleScanComplete} />}

          {activeTab === 'batch' && <BatchAndMessageView onScanComplete={() => handleScanComplete()} />}

          {activeTab === 'history' && (
            <ScanHistoryView
              scans={allScans}
              loading={loadingData}
              onSelectReport={(report) => setSelectedReport(report)}
              onDeleteScan={(id) => void handleDeleteScan(id)}
            />
          )}

          {activeTab === 'mobile' && <AndroidAndDocsView />}
        </main>
      </div>
    </div>
  );
}

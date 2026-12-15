deploy link: https://ai-powered-upi-fraud-link-and-malicious-ne4e.onrender.com

# AI-Powered UPI Fraud Link and Malicious APK Detection System

An intelligent cybersecurity platform protecting users against online payment fraud, UPI collect scams, phishing websites, and malicious Android APK applications before they click, pay, or install.

## Project Structure

- `server.ts` — Express REST API server, Vite integration, APK quarantine & immediate retention deletion
- `server/`
  - `db.ts` — Parameterized SQLite persistence (`data/security_scans.db`) and APK retention audit log
  - `urlAnalyzer.ts` — URL lexical/structure parser, brand impersonation detector, SSRF-protected redirect tracer, RDAP domain age check, and Google Safe Browsing / VirusTotal integrations
  - `upiAnalyzer.ts` — UPI URI & QR payload analyzer (`upi://pay`, `upi://collect`, `upi://mandate`), NPCI PSP suffix validation, social-engineering detector, and embedded URL inspection
  - `axmlParser.ts` — Binary `AndroidManifest.xml` (AXML) parser + synthetic binary APK test fixture builder
  - `apkAnalyzer.ts` — Non-executing static APK analyzer (SHA-256/MD5 hashing, permissions & dangerous combinations, DEX bytecode indicator scan, signature inspection, VirusTotal hash lookup)
  - `mlScorer.ts` — Logistic Regression + Random Forest ML ensemble scoring engine
  - `geminiExplainer.ts` — Server-side Google Gemini API (`@google/genai`) threat explanation generator
- `src/` — React + TypeScript + Tailwind CSS dark cybersecurity dashboard, URL/UPI/QR/APK scanners, and scan history explorer
- `android-app/` — Android Studio Kotlin mobile companion (`ShareReceiverActivity`, `ApkScannerActivity`, `ScanHistoryActivity`)
- `backend-python/` — Python Scikit-learn ML training/inference reference module
- `tests/` — Automated verification test suite

## Security Safeguards

1. **Zero Execution / Zero Payment Initiation**: Uploaded APKs are never installed or executed; UPI links are never executed or authorized.
2. **Quarantine & Immediate Retention Purge**: Uploaded `.apk` files (max 50 MB, ZIP magic validated) are quarantined under `quarantine_apks/` during static inspection and deleted immediately after analysis completes.
3. **Server-Side Secrets Only**: `GEMINI_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, and `VIRUSTOTAL_API_KEY` are accessed strictly on the server and never exposed to client bundles.
4. **SSRF Protection**: Live URL header/redirect probes resolve DNS first and block loopback, private, and link-local IP ranges.
5. **Honest Reporting**: Unconfigured external APIs (e.g., VirusTotal, Google Safe Browsing) are explicitly listed under *Checks Unavailable* rather than mocked. Every SAFE report includes a clear disclaimer that SAFE does not guarantee 100% safety.

## Running Locally

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

### Environment Variables

Configure via `.env` or runtime secrets:

- `GEMINI_API_KEY` — Enables AI-generated plain-language threat explanations
- `GOOGLE_SAFE_BROWSING_API_KEY` *(optional)* — Enables live Google Safe Browsing v4 URL threat lookups
- `VIRUSTOTAL_API_KEY` *(optional)* — Enables VirusTotal v3 URL and APK SHA-256 hash lookups

## Running Verification Tests

```bash
npx tsx --test tests/analyzer.test.ts
```

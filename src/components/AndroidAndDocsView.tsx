import { Check, Copy, Shield, Smartphone } from 'lucide-react';
import { useState } from 'react';

const ANDROID_MANIFEST_SNIPPET = `<!-- android-app/app/src/main/AndroidManifest.xml -->
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.sentinelpay.security">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:usesCleartextTraffic="false"
        android:label="@string/app_name">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <!-- Receives URLs shared by users from WhatsApp, SMS, or browsers -->
        <activity
            android:name=".ShareReceiverActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="text/plain" />
            </intent-filter>
        </activity>
    </application>
</manifest>`;

const SHARE_ACTIVITY_SNIPPET = `// android-app/app/src/main/java/com/sentinelpay/security/ShareReceiverActivity.kt
class ShareReceiverActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT)?.trim().orEmpty()
        val extractedUrl = extractFirstUrlOrUpi(sharedText)

        // Scan-before-open workflow: NEVER auto-launch shared URLs
        if (extractedUrl != null) {
            lifecycleScope.launch {
                val report = SecurityApiClient.scanTarget(extractedUrl)
                showWarningAndResultDialog(report)
            }
        }
    }
}`;

const APK_PICKER_SNIPPET = `// android-app/app/src/main/java/com/sentinelpay/security/ApkScannerActivity.kt
// Uses Android Storage Access Framework (ACTION_OPEN_DOCUMENT) with explicit user selection.
private val pickApkLauncher = registerForActivityResult(
    ActivityResultContracts.OpenDocument()
) { uri: Uri? ->
    uri?.let { selectedUri ->
        // Streams bytes via ContentResolver to /api/scan/apk without installing or executing
        uploadApkForStaticScan(selectedUri)
    }
}`;

const WEBVIEW_GUARD_SNIPPET = `// android-app/.../Activities.kt — Denies automatic Gallery, Camera, Mic & GPS access in WebView
class HardenedWebChromeGuard(
    private val onBlockedAccess: (String) -> Unit
) : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) {
        request.deny() // Never auto-grant Camera / Microphone / Protected Media
        onBlockedAccess("Blocked WebView permission: \${request.resources.joinToString()}")
    }
    override fun onGeolocationPermissionsShowPrompt(origin: String, callback: GeolocationPermissions.Callback) {
        callback.invoke(origin, false, false) // Refuse GPS location leaks
    }
    override fun onShowFileChooser(
        webView: WebView?, filePathCallback: ValueCallback<Array<Uri>>?, params: FileChooserParams?
    ): Boolean {
        filePathCallback?.onReceiveValue(null) // Block unverified Gallery / Storage file picker
        return true
    }
}`;

export function AndroidAndDocsView() {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  function copySnippet(key: string, text: string) {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  }

  return (
    <div className="space-y-8">
      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="flex items-start gap-4">
          <Smartphone className="mt-1 h-6 w-6 shrink-0 text-sky-400" aria-hidden="true" />
          <div className="space-y-2">
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Android Mobile Protection Companion (Kotlin &amp; Android SDK)
            </h2>
            <p className="max-w-3xl text-sm leading-relaxed text-slate-400">
              The complete Android Studio project is included under <span className="font-mono text-slate-200">/android-app</span>. It implements Android-supported share targets (<span className="font-mono text-slate-300">ACTION_SEND</span>), Storage Access Framework APK selection (<span className="font-mono text-slate-300">OpenDocument</span>), scan-before-open warnings, local Room/SQLite history, and notification channels.
            </p>
          </div>
        </div>

        <div className="mt-6 grid gap-6 border-t border-slate-800 pt-6 md:grid-cols-2">
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-100">Supported Android API Capabilities</h3>
            <ul className="space-y-1.5 text-xs leading-relaxed text-slate-300">
              <li>· Share any suspicious SMS, WhatsApp, or browser link directly to the app via <span className="font-mono">Intent.ACTION_SEND</span></li>
              <li>· Scan-before-open verification screen before users choose whether to proceed</li>
              <li>· User-selected pre-install APK scanning via Storage Access Framework (<span className="font-mono">ActivityResultContracts.OpenDocument</span>)</li>
              <li>· Notification alerts using <span className="font-mono">NotificationManager</span> with runtime <span className="font-mono">POST_NOTIFICATIONS</span> permission</li>
            </ul>
          </div>
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-100">Explicit Platform Boundaries</h3>
            <ul className="space-y-1.5 text-xs leading-relaxed text-slate-400">
              <li>· Does not claim system-wide automatic interception of every tapped link without user share or default-browser selection</li>
              <li>· Does not claim to block OS PackageInstaller globally or scan third-party private app sandboxes</li>
              <li>· Never initiates UPI transactions or executes downloaded APK files</li>
            </ul>
          </div>
        </div>
      </section>

      <section className="space-y-4">
        <CodeBlockCard
          title="AndroidManifest.xml (Share Target & Strict Cleartext Disabled)"
          code={ANDROID_MANIFEST_SNIPPET}
          copied={copiedKey === 'manifest'}
          onCopy={() => copySnippet('manifest', ANDROID_MANIFEST_SNIPPET)}
        />
        <CodeBlockCard
          title="ShareReceiverActivity.kt (Scan-Before-Open Flow)"
          code={SHARE_ACTIVITY_SNIPPET}
          copied={copiedKey === 'share'}
          onCopy={() => copySnippet('share', SHARE_ACTIVITY_SNIPPET)}
        />
        <CodeBlockCard
          title="ApkScannerActivity.kt (Pre-Install APK Picker via Storage Access Framework)"
          code={APK_PICKER_SNIPPET}
          copied={copiedKey === 'apk'}
          onCopy={() => copySnippet('apk', APK_PICKER_SNIPPET)}
        />
        <CodeBlockCard
          title="HardenedWebChromeGuard.kt (Blocks Auto-Granted Gallery, Camera & GPS in WebView)"
          code={WEBVIEW_GUARD_SNIPPET}
          copied={copiedKey === 'webview'}
          onCopy={() => copySnippet('webview', WEBVIEW_GUARD_SNIPPET)}
        />
      </section>

      <section className="rounded-xl border border-slate-800 bg-[#0F1623] p-6">
        <div className="flex items-start gap-3">
          <Shield className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
          <div className="space-y-2 text-xs leading-relaxed text-slate-300">
            <h3 className="text-sm font-semibold text-slate-100">Multi-Layer Detection Architecture</h3>
            <p>
              1. <strong>Deterministic Static &amp; Lexical Engines</strong> parse URLs, UPI URIs, and binary <span className="font-mono">AndroidManifest.xml</span> + <span className="font-mono">classes*.dex</span> bytecode without execution.
            </p>
            <p>
              2. <strong>Machine Learning Ensemble</strong> combines calibrated Logistic Regression and Random Forest classifiers across URL, UPI, and APK feature vectors (also available as a standalone Python Scikit-learn training script in <span className="font-mono">/backend-python</span>).
            </p>
            <p>
              3. <strong>Threat Intelligence &amp; Gemini AI Explanations</strong> query configured Google Safe Browsing / VirusTotal feeds and synthesize human-readable warnings via server-side Gemini API calls without ever exposing API keys or payment credentials.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}

function CodeBlockCard({
  title,
  code,
  copied,
  onCopy,
}: {
  title: string;
  code: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0F1623]">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3">
        <span className="text-xs font-semibold text-slate-200">{title}</span>
        <button
          type="button"
          onClick={onCopy}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700 whitespace-nowrap shrink-0"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="overflow-x-auto bg-[#090D16] p-5 font-mono text-xs leading-relaxed text-slate-300">
        <code>{code}</code>
      </pre>
    </div>
  );
}

package com.sentinelpay.security

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var historyDb: LocalScanHistoryDb
    private lateinit var resultText: TextView

    private val requestNotificationPerm =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        historyDb = LocalScanHistoryDb(this)
        ensureNotificationChannel()
        requestNotificationPermissionIfNeeded()

        val input = EditText(this).apply {
            hint = "Paste URL or upi:// payment link"
        }
        val scanBtn = Button(this).apply { text = "Scan Link Before Opening" }
        val apkBtn = Button(this).apply { text = "Select APK File to Scan" }
        val historyBtn = Button(this).apply { text = "View Scan History" }
        resultText = TextView(this).apply {
            text = "Share any link from SMS/WhatsApp to PayGuard Sentinel, or paste a URL / UPI link above."
            setPadding(0, 24, 0, 0)
        }

        scanBtn.setOnClickListener {
            val target = input.text.toString().trim()
            if (target.isEmpty()) return@setOnClickListener
            runManualScan(target)
        }
        apkBtn.setOnClickListener {
            startActivity(Intent(this, ApkScannerActivity::class.java))
        }
        historyBtn.setOnClickListener {
            startActivity(Intent(this, ScanHistoryActivity::class.java))
        }

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
            addView(input)
            addView(scanBtn)
            addView(apkBtn)
            addView(historyBtn)
            addView(resultText)
        }
        setContentView(ScrollView(this).apply { addView(layout) })
    }

    private fun runManualScan(target: String) {
        resultText.text = "Analyzing target..."
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                if (target.startsWith("upi://", ignoreCase = true) || (!target.contains("://") && target.contains("@"))) {
                    SecurityApiClient.scanUpi(target)
                } else {
                    SecurityApiClient.scanUrl(target)
                }
            }
            historyDb.saveScan(result)
            postSecurityNotification(result)
            resultText.text = formatReport(result)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                requestNotificationPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            "threat_alerts",
            "Security Scan Warnings",
            NotificationManager.IMPORTANCE_HIGH
        )
        manager.createNotificationChannel(channel)
    }

    private fun postSecurityNotification(report: SecurityScanResult) {
        if (report.classification == "SAFE") return
        val manager = getSystemService(NotificationManager::class.java)
        val notif = NotificationCompat.Builder(this, "threat_alerts")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("${report.classification} (${report.riskScore}/100)")
            .setContentText(report.recommendedAction)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()
        manager.notify(report.id.hashCode(), notif)
    }
}

class ShareReceiverActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT)?.trim().orEmpty()
        val extracted = extractTarget(sharedText)

        val statusView = TextView(this).apply {
            setPadding(48, 48, 48, 48)
            text = if (extracted == null) {
                "No URL or UPI link found in shared text."
            } else {
                "Scanning shared target before opening:\n$extracted"
            }
        }
        val openAnywayBtn = Button(this).apply {
            text = "Open Link in Browser (Only if Safe)"
            isEnabled = false
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
            addView(statusView)
            addView(openAnywayBtn)
        }
        setContentView(ScrollView(this).apply { addView(container) })

        if (extracted != null) {
            val db = LocalScanHistoryDb(this)
            lifecycleScope.launch {
                val report = withContext(Dispatchers.IO) {
                    if (extracted.startsWith("upi://", ignoreCase = true)) {
                        SecurityApiClient.scanUpi(extracted)
                    } else {
                        SecurityApiClient.scanUrl(extracted)
                    }
                }
                db.saveScan(report)
                statusView.text = formatReport(report)
                // Only allow explicit user-initiated opening for HTTP/HTTPS URLs when SAFE
                if (report.classification == "SAFE" && extracted.startsWith("http")) {
                    openAnywayBtn.isEnabled = true
                    openAnywayBtn.setOnClickListener {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(extracted)))
                    }
                }
            }
        }
    }

    private fun extractTarget(text: String): String? {
        val regex = Regex("""(upi://[^\s]+|https?://[^\s]+)""", RegexOption.IGNORE_CASE)
        return regex.find(text)?.value
    }
}

class ApkScannerActivity : ComponentActivity() {
    private lateinit var outputView: TextView

    private val pickApk =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri == null) return@registerForActivityResult
            val fileName = uri.lastPathSegment?.substringAfterLast('/') ?: "selected.apk"
            outputView.text = "Uploading $fileName for static manifest and DEX analysis (not installing)..."
            val db = LocalScanHistoryDb(this)

            lifecycleScope.launch {
                val report = withContext(Dispatchers.IO) {
                    contentResolver.openInputStream(uri)?.use { stream ->
                        SecurityApiClient.scanApkStream(fileName, stream)
                    } ?: throw IllegalStateException("Could not open selected APK URI")
                }
                db.saveScan(report)
                outputView.text = formatReport(report)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pickBtn = Button(this).apply { text = "Select APK File from Device Storage" }
        outputView = TextView(this).apply {
            text = "Choose an APK file before installing it. PayGuard Sentinel inspects permissions and signatures statically."
            setPadding(0, 24, 0, 0)
        }
        pickBtn.setOnClickListener {
            pickApk.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
            addView(pickBtn)
            addView(outputView)
        })
    }
}

class ScanHistoryActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val db = LocalScanHistoryDb(this)
        val items = db.listRecent()
        val text = if (items.isEmpty()) {
            "No local scans recorded yet."
        } else {
            items.joinToString("\n\n---\n\n") {
                "[${it.scanType.uppercase()}] ${it.targetName}\nVerdict: ${it.classification} (${it.riskScore}/100)\n${it.explanation}"
            }
        }
        setContentView(ScrollView(this).apply {
            addView(TextView(this@ScanHistoryActivity).apply {
                setPadding(48, 48, 48, 48)
                this.text = text
            })
        })
    }
}

/**
 * Hardened WebChromeClient preventing untrusted web links from automatically
 * acquiring Gallery/File access, Camera, Microphone, or GPS Location inside WebView.
 */
class HardenedWebChromeGuard(
    private val onBlockedAccess: (String) -> Unit
) : android.webkit.WebChromeClient() {
    override fun onPermissionRequest(request: android.webkit.PermissionRequest) {
        request.deny()
        onBlockedAccess("Blocked automatic WebView permission request: ${request.resources.joinToString()}")
    }

    override fun onGeolocationPermissionsShowPrompt(
        origin: String,
        callback: android.webkit.GeolocationPermissions.Callback
    ) {
        callback.invoke(origin, false, false)
        onBlockedAccess("Blocked GPS Geolocation request from $origin")
    }

    override fun onShowFileChooser(
        webView: android.webkit.WebView?,
        filePathCallback: android.webkit.ValueCallback<Array<Uri>>?,
        fileChooserParams: FileChooserParams?
    ): Boolean {
        filePathCallback?.onReceiveValue(null)
        onBlockedAccess("Blocked unverified Gallery / Storage file picker prompt")
        return true
    }
}

private fun formatReport(r: SecurityScanResult): String {
    return buildString {
        appendLine("Target: ${r.targetName}")
        appendLine("Classification: ${r.classification}")
        appendLine("Risk Score: ${r.riskScore}/100")
        appendLine()
        appendLine("Analysis: ${r.explanation}")
        appendLine()
        appendLine("Recommended Action: ${r.recommendedAction}")
        if (r.indicators.isNotEmpty()) {
            appendLine()
            appendLine("Indicators:")
            r.indicators.forEach { appendLine("- $it") }
        }
        appendLine()
        appendLine(r.disclaimer)
    }
}

package com.sentinelpay.security

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

data class SecurityScanResult(
    val id: String,
    val scanType: String,
    val targetName: String,
    val classification: String,
    val riskScore: Int,
    val indicators: List<String>,
    val explanation: String,
    val recommendedAction: String,
    val disclaimer: String,
    val createdAt: String
)

object SecurityApiClient {
    fun scanUrl(rawUrl: String): SecurityScanResult {
        return postJson("/api/scan/url", JSONObject().put("url", rawUrl))
    }

    fun scanUpi(payload: String): SecurityScanResult {
        return postJson("/api/scan/upi", JSONObject().put("payload", payload))
    }

    fun scanApkStream(fileName: String, inputStream: InputStream): SecurityScanResult {
        val boundary = "----PayGuardBoundary${UUID.randomUUID()}"
        val endpoint = URL("${BuildConfig.API_BASE_URL}/api/scan/apk")
        val conn = (endpoint.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
        }

        conn.outputStream.use { out ->
            val writer = OutputStreamWriter(out, Charsets.UTF_8)
            writer.append("--$boundary\r\n")
            writer.append("Content-Disposition: form-data; name=\"apk\"; filename=\"$fileName\"\r\n")
            writer.append("Content-Type: application/vnd.android.package-archive\r\n\r\n")
            writer.flush()
            inputStream.copyTo(out)
            out.flush()
            writer.append("\r\n--$boundary--\r\n")
            writer.flush()
        }

        val status = conn.responseCode
        val body = (if (status in 200..299) conn.inputStream else conn.errorStream)
            .bufferedReader().use { it.readText() }
        if (status !in 200..299) {
            throw IllegalStateException("APK scan failed ($status): $body")
        }
        return parseReport(JSONObject(body))
    }

    private fun postJson(path: String, payload: JSONObject): SecurityScanResult {
        val endpoint = URL("${BuildConfig.API_BASE_URL}$path")
        val conn = (endpoint.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 10_000
            readTimeout = 20_000
            setRequestProperty("Content-Type", "application/json")
        }

        conn.outputStream.use { os ->
            os.write(payload.toString().toByteArray(Charsets.UTF_8))
        }

        val status = conn.responseCode
        val body = (if (status in 200..299) conn.inputStream else conn.errorStream)
            .bufferedReader().use { it.readText() }
        if (status !in 200..299) {
            throw IllegalStateException("Scan API error ($status): $body")
        }
        return parseReport(JSONObject(body))
    }

    private fun parseReport(json: JSONObject): SecurityScanResult {
        val indArray: JSONArray = json.optJSONArray("suspiciousIndicators") ?: JSONArray()
        val indicators = List(indArray.length()) { idx -> indArray.optString(idx) }
        return SecurityScanResult(
            id = json.optString("id"),
            scanType = json.optString("scanType"),
            targetName = json.optString("targetName"),
            classification = json.optString("classification"),
            riskScore = json.optInt("riskScore"),
            indicators = indicators,
            explanation = json.optString("analysisExplanation"),
            recommendedAction = json.optString("recommendedAction"),
            disclaimer = json.optString("safetyDisclaimer"),
            createdAt = json.optString("createdAt")
        )
    }
}

class LocalScanHistoryDb(context: Context) :
    SQLiteOpenHelper(context, "payguard_history.db", null, 1) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE scan_history (
                id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                target_name TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    fun saveScan(result: SecurityScanResult) {
        val values = ContentValues().apply {
            put("id", result.id)
            put("scan_type", result.scanType)
            put("target_name", result.targetName)
            put("classification", result.classification)
            put("risk_score", result.riskScore)
            put("explanation", result.explanation)
            put("created_at", result.createdAt)
        }
        writableDatabase.insertWithOnConflict("scan_history", null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun listRecent(limit: Int = 50): List<SecurityScanResult> {
        val items = mutableListOf<SecurityScanResult>()
        readableDatabase.rawQuery(
            "SELECT id, scan_type, target_name, classification, risk_score, explanation, created_at FROM scan_history ORDER BY created_at DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { cursor ->
            while (cursor.moveToNext()) {
                items.add(
                    SecurityScanResult(
                        id = cursor.getString(0),
                        scanType = cursor.getString(1),
                        targetName = cursor.getString(2),
                        classification = cursor.getString(3),
                        riskScore = cursor.getInt(4),
                        indicators = emptyList(),
                        explanation = cursor.getString(5),
                        recommendedAction = "",
                        disclaimer = "",
                        createdAt = cursor.getString(6)
                    )
                )
            }
        }
        return items
    }
}

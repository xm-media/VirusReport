package com.virusreport.app.data.platforms

import com.virusreport.app.data.DetectionRow
import com.virusreport.app.data.Fmt
import com.virusreport.app.data.HashTriple
import com.virusreport.app.data.Http
import com.virusreport.app.data.HttpResp
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.PlatformResult
import com.virusreport.app.data.QueryStatus
import com.virusreport.app.data.RowCategory
import com.virusreport.app.data.UploadResult
import com.virusreport.app.data.UploadStatus
import com.virusreport.app.data.Verdict
import com.virusreport.app.data.doubleOrNull
import com.virusreport.app.data.intOrNull
import com.virusreport.app.data.longOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONArray
import org.json.JSONObject

/**
 * Hybrid Analysis (Falcon Sandbox) API v2
 *
 * 查询: POST https://www.hybrid-analysis.com/api/v2/search/hash   form: hash={hash}
 * 认证: Header  api-key: {key}，且强制要求 User-Agent: FalconSandbox
 * 校验: GET /api/v2/key/current
 */
object HybridAnalysisApi {

    private const val BASE = "https://www.hybrid-analysis.com/api/v2"
    private const val UA = "FalconSandbox"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val hash = hashes.primary() ?: return errorResult("缺少哈希")
        val resp: HttpResp = Http.postForm(
            "$BASE/search/hash",
            mapOf("hash" to hash),
            "api-key" to apiKey,
            "User-Agent" to UA
        )
        return when {
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或权限不足")
            resp.code == 429 -> errorResult("触发限速，请稍后重试")
            resp.code != 200 -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
            else -> {
                val arr = resp.jsonArray ?: return errorResult("响应解析失败")
                if (arr.length() == 0) notFound() else parse(arr)
            }
        }
    }

    private fun parse(arr: JSONArray): PlatformResult {
        val d: JSONObject = arr.optJSONObject(0) ?: return notFound()

        val verdict = when (d.strOrNull("verdict")) {
            "malicious" -> Verdict.MALICIOUS
            "suspicious" -> Verdict.SUSPICIOUS
            "whitelisted", "no_specific_threat", "interesting" -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }
        val vxFamily = d.strOrNull("vx_family")?.takeIf { it != "null" }
        val threatHuman = d.strOrNull("threat_human")?.takeIf { it != "null" }
        val threatScore = d.intOrNull("threat_score")
        val avDetect = d.doubleOrNull("av_detect")
        val rowCategory = when (verdict) {
            Verdict.MALICIOUS -> RowCategory.MALICIOUS
            Verdict.SUSPICIOUS -> RowCategory.SUSPICIOUS
            Verdict.CLEAN -> RowCategory.UNDETECTED
            else -> RowCategory.UNDETECTED
        }
        val resultText = listOfNotNull(
            vxFamily,
            threatHuman,
            threatScore?.let { "威胁评分 $it/100" },
            avDetect?.let { "AV 检出率 ${it.toInt()}%" }
        ).joinToString(" · ").ifBlank { d.strOrNull("verdict") ?: "sandbox" }

        val sha256 = d.strOrNull("sha256")
        return PlatformResult(
            platform = PlatformId.HYBRIDANALYSIS,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = vFamilyOr(vxFamily, threatHuman),
            fileName = d.strOrNull("submit_name"),
            fileType = d.strOrNull("file_type_desc") ?: d.strOrNull("type"),
            fileSize = d.longOrNull("size"),
            firstSeenMs = Fmt.parseDate(d.strOrNull("first_seen")),
            sha256 = sha256,
            sha1 = d.strOrNull("sha1"),
            md5 = d.strOrNull("md5"),
            detectedCount = if (verdict == Verdict.MALICIOUS) 1 else 0,
            suspiciousCount = if (verdict == Verdict.SUSPICIOUS) 1 else 0,
            totalCount = 1,
            rows = listOf(DetectionRow("HybridAnalysis", rowCategory, resultText)),
            note = threatScore?.let { "威胁评分 $it/100" } ?: d.strOrNull("verdict"),
            reportUrl = sha256?.let { "https://www.hybrid-analysis.com/search?query=$it" }
        )
    }

    private fun vFamilyOr(a: String?, b: String?): String? =
        a?.takeIf { it.isNotBlank() } ?: b?.takeIf { it.isNotBlank() }

    /** Key 校验 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.get("$BASE/key/current", "api-key" to apiKey, "User-Agent" to UA)
        return when {
            resp.code == 200 -> true to "HybridAnalysis Key 校验通过"
            resp.code == 401 || resp.code == 403 -> false to "API Key 无效或权限不足"
            resp.code == 429 -> true to "Key 有效（已触发限速）"
            else -> false to (resp.jsonMessage ?: "HTTP ${resp.code} 校验失败")
        }
    }

    /** 主动上传样本：POST /api/v2/submit/file（multipart "file"） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val resp = Http.postMultipart(
            "$BASE/submit/file", "file", fileName, fileBytes,
            headers = arrayOf("api-key" to apiKey, "User-Agent" to UA)
        )
        return when {
            resp.code == 200 -> UploadResult(
                PlatformId.HYBRIDANALYSIS, UploadStatus.SUBMITTED,
                "已提交沙箱分析（约 2-5 分钟出报告）",
                reportUrl = hashes.sha256?.let { "https://www.hybrid-analysis.com/search?query=$it" }
            )
            resp.code == 401 || resp.code == 403 -> failed("API Key 无效或权限不足")
            resp.code == 429 -> failed("触发限速，请稍后重试")
            resp.code == 413 -> failed("文件超出大小限制（100MB）")
            else -> failed(resp.jsonMessage ?: "HTTP ${resp.code} 上传失败")
        }
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.HYBRIDANALYSIS,
        status = QueryStatus.NOT_FOUND,
        note = "无沙箱分析记录"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.HYBRIDANALYSIS,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.HYBRIDANALYSIS, UploadStatus.FAILED, msg
    )
}

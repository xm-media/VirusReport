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
import com.virusreport.app.data.optArrOrNull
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
        // 优先 SHA-256（HA 校验最严格）；表单请求，400 时自动降级 JSON 重试
        val resp: HttpResp = Http.postForm(
            "$BASE/search/hash",
            mapOf("hash" to hash),
            "api-key" to apiKey,
            "User-Agent" to UA
        )
        return when {
            // 400 Input data validation：部分账户/版本要求 JSON body，自动重试
            resp.code == 400 -> queryJson(apiKey, hash)
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或权限不足")
            resp.code == 429 -> errorResult("触发限速，请稍后重试")
            resp.code != 200 -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
            else -> {
                val arr = resp.jsonArray ?: return errorResult("响应解析失败")
                if (arr.length() == 0) notFound() else parse(arr)
            }
        }
    }

    /** JSON body 查询（form 请求 400 时的降级通道） */
    private suspend fun queryJson(apiKey: String, hash: String): PlatformResult {
        val body = JSONObject().put("hash", hash)
        val resp: HttpResp = Http.postJson(
            "$BASE/search/hash", body,
            "api-key" to apiKey,
            "User-Agent" to UA
        )
        return when {
            resp.code == 200 -> {
                val arr = resp.jsonArray ?: return errorResult("响应解析失败")
                if (arr.length() == 0) notFound() else parse(arr)
            }
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或权限不足")
            resp.code == 429 -> errorResult("触发限速，请稍后重试")
            else -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "查询失败"}")
        }
    }

    private fun parse(arr: JSONArray): PlatformResult {
        // 响应为数组：优先取已完成分析（is_finished）的记录
        var d: JSONObject = arr.optJSONObject(0) ?: return notFound()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            if (item.optBoolean("is_finished", false) ||
                item.strOrNull("state")?.uppercase() == "SUCCESS"
            ) {
                d = item
                break
            }
        }

        val verdict = when (d.strOrNull("verdict")) {
            "malicious" -> Verdict.MALICIOUS
            "suspicious" -> Verdict.SUSPICIOUS
            "whitelisted", "no_specific_threat", "interesting", "no specific threat" -> Verdict.CLEAN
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

        // 动态行为：classification_tags 行为标签 + domains 外联域名
        val behaviorTags = mutableListOf<String>()
        d.optArrOrNull("classification_tags")?.let { a ->
            for (i in 0 until a.length()) {
                val v = a.optString(i)
                if (v.isNotBlank() && v != "null") behaviorTags.add(v)
            }
        }
        val networkIndicators = mutableListOf<String>()
        d.optArrOrNull("domains")?.let { a ->
            for (i in 0 until a.length()) {
                val v = a.optString(i)
                if (v.isNotBlank() && v != "null") networkIndicators.add(v)
            }
        }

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
            behaviorTags = behaviorTags,
            networkIndicators = networkIndicators,
            typeLabel = behaviorTags.firstOrNull { it.contains("trojan", true) || it.contains("rat", true) },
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

    /** 主动上传样本：POST /api/v2/submit/file（multipart "file" + environment_id=160） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        // 首次：带 environment_id（160 = Windows 10 64 bit）
        var resp = Http.postMultipart(
            "$BASE/submit/file", "file", fileName, fileBytes,
            fields = mapOf("environment_id" to "160"),
            headers = arrayOf("api-key" to apiKey, "User-Agent" to UA)
        )
        // 400 且提示参数校验失败：去掉 environment_id 用服务器默认环境重试
        if (resp.code == 400) {
            resp = Http.postMultipart(
                "$BASE/submit/file", "file", fileName, fileBytes,
                headers = arrayOf("api-key" to apiKey, "User-Agent" to UA)
            )
        }
        return when {
            resp.code == 200 -> UploadResult(
                PlatformId.HYBRIDANALYSIS, UploadStatus.SUBMITTED,
                "已提交沙箱分析（约 2-5 分钟出报告）",
                reportUrl = hashes.sha256?.let { "https://www.hybrid-analysis.com/search?query=$it" }
            )
            resp.code == 401 || resp.code == 403 -> failed(
                resp.jsonMessage ?: "API Key 无效或权限不足（免费版 Key 可能无提交权限）"
            )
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

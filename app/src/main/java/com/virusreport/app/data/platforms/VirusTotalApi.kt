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
import com.virusreport.app.data.intOrNull
import com.virusreport.app.data.longOrNull
import com.virusreport.app.data.optArrOrNull
import com.virusreport.app.data.optObjOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONObject

/**
 * VirusTotal v3 API
 *
 * 查询: GET https://www.virustotal.com/api/v3/files/{hash}
 * 认证: Header  x-apikey: {key}
 * 校验: 使用 EICAR 测试哈希做一次轻量查询（200/404 视为 Key 有效，401 无效，429 限速但有效）
 */
object VirusTotalApi {

    private const val BASE = "https://www.virustotal.com/api/v3"
    /** EICAR 测试文件 SHA256（仅用于 Key 校验，消耗一次配额） */
    private const val EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val hash = hashes.primary() ?: return errorResult("缺少哈希")
        val resp: HttpResp = Http.get("$BASE/files/$hash", "x-apikey" to apiKey)
        return when {
            resp.code == 404 -> notFound()
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或无权限")
            resp.code == 429 -> errorResult("触发限速（免费版 4 次/分钟），请稍后重试")
            resp.code != 200 -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
            else -> parse(resp.body ?: return errorResult("空响应"), hashes)
        }
    }

    /**
     * 免 Key 查询（Beta）：走 VirusTotal 网页端公开 UI 接口，无需 API Key。
     * 接口: GET https://www.virustotal.com/ui/files/{hash}
     * 需模拟网页端请求头（x-tool: vt-ui-main + 浏览器 UA + Referer），否则被 401/403 拒绝。
     * 响应结构与官方 API v3 一致（data.attributes.*），解析逻辑复用。
     * 注意：非官方承诺接口，可能限速或变动，仅供 Beta 体验。
     */
    suspend fun queryFree(hashes: HashTriple): PlatformResult {
        val hash = hashes.primary() ?: return errorResult("缺少哈希")
        val resp: HttpResp = Http.get(
            "https://www.virustotal.com/ui/files/$hash",
            "x-tool" to "vt-ui-main",
            "User-Agent" to "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "Referer" to "https://www.virustotal.com/gui/home",
            "Accept" to "application/json",
            "Accept-Language" to "zh-CN,zh;q=0.9,en;q=0.8"
        )
        if (resp.code != 200) {
            return when {
                resp.code == 404 -> notFound().copy(note = "未检出记录（免Key通道）")
                resp.code == 401 || resp.code == 403 ->
                    errorResult("免Key通道被拒绝（可能触发风控），建议配置 API Key")
                resp.code == 429 -> errorResult("免Key通道限速，请稍后重试或改用 API Key")
                else -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "免Key通道请求失败"}")
            }
        }
        val body = resp.body ?: return errorResult("空响应")
        val result = parse(body, hashes)
        return if (result.status == QueryStatus.SUCCESS) {
            result.copy(
                note = (result.note?.plus(" · ") ?: "") + "免Key通道",
                detail = "数据来自 VirusTotal 公开 UI 接口（Beta）"
            )
        } else {
            result
        }
    }

    private fun parse(body: String, input: HashTriple): PlatformResult {
        val root = JSONObject(body)
        val attrs = root.optObjOrNull("data")?.optObjOrNull("attributes")
            ?: return notFound()

        val stats = attrs.optObjOrNull("last_analysis_stats")
        val malicious = stats?.intOrNull("malicious") ?: 0
        val suspicious = stats?.intOrNull("suspicious") ?: 0
        val undetected = stats?.intOrNull("undetected") ?: 0
        val harmless = stats?.intOrNull("harmless") ?: 0
        val timeout = stats?.intOrNull("timeout") ?: 0
        val total = malicious + suspicious + undetected + harmless + timeout

        val verdict = when {
            malicious > 0 -> Verdict.MALICIOUS
            suspicious > 0 -> Verdict.SUSPICIOUS
            total > 0 -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }

        // 多引擎明细
        val rows = mutableListOf<DetectionRow>()
        attrs.optObjOrNull("last_analysis_results")?.let { results ->
            val keys = results.keys()
            while (keys.hasNext()) {
                val engineKey = keys.next()
                val e = results.optJSONObject(engineKey) ?: continue
                val engineName = e.strOrNull("engine_name") ?: engineKey
                val category = when (e.strOrNull("category")) {
                    "malicious" -> RowCategory.MALICIOUS
                    "suspicious" -> RowCategory.SUSPICIOUS
                    "harmless" -> RowCategory.HARMLESS
                    "timeout" -> RowCategory.TIMEOUT
                    else -> RowCategory.UNDETECTED
                }
                val resultText = e.strOrNull("result") ?: when (category) {
                    RowCategory.MALICIOUS -> "malicious"
                    RowCategory.SUSPICIOUS -> "suspicious"
                    RowCategory.HARMLESS -> "harmless"
                    RowCategory.TIMEOUT -> "timeout"
                    else -> "undetected"
                }
                rows.add(DetectionRow(engineName, category, resultText))
            }
        }

        val threatLabel = attrs.optObjOrNull("popular_threat_classification")
            ?.strOrNull("suggested_threat_label")
        val fileName = attrs.strOrNull("meaningful_name")
            ?: attrs.optArrOrNull("names")?.let { arr -> if (arr.length() > 0) arr.optString(0) else null }
        val firstSeen = attrs.longOrNull("first_seen_date")
            ?: attrs.longOrNull("first_submission_date")

        // 行为标签 / 签名信息 / 恶意类型（popular_threat_category）
        val tags: List<String> = attrs.optArrOrNull("tags")?.let { arr ->
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { it.isNotBlank() } }
        }.orEmpty()
        val signatureInfo = attrs.optObjOrNull("signature_info")?.let { sig ->
            when (sig.strOrNull("verified")?.lowercase()) {
                "signed", "true" -> "已签名" + (sig.strOrNull("product")?.let { " · $it" } ?: "")
                "unsigned", "false" -> "未签名"
                else -> null
            }
        }
        val typeLabel = attrs.optObjOrNull("popular_threat_classification")
            ?.optArrOrNull("popular_threat_category")
            ?.let { arr -> if (arr.length() > 0) arr.optJSONObject(0)?.strOrNull("value") else null }

        val sha256 = attrs.strOrNull("sha256") ?: input.sha256
        return PlatformResult(
            platform = PlatformId.VIRUSTOTAL,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = threatLabel,
            fileName = fileName,
            fileType = attrs.strOrNull("type_description"),
            fileSize = attrs.longOrNull("size"),
            firstSeenMs = firstSeen?.let { if (it < 10_000_000_000L) it * 1000 else it },
            sha256 = sha256,
            sha1 = attrs.strOrNull("sha1") ?: input.sha1,
            md5 = attrs.strOrNull("md5") ?: input.md5,
            detectedCount = malicious,
            suspiciousCount = suspicious,
            totalCount = if (total > 0) total else null,
            rows = rows,
            behaviorTags = tags,
            signatureInfo = signatureInfo,
            typeLabel = typeLabel,
            note = if (total > 0) "$malicious / $total 引擎检出" else null,
            reportUrl = sha256?.let { "https://www.virustotal.com/gui/file/$it" }
        )
    }

    /** Key 校验：EICAR 查询 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.get("$BASE/files/$EICAR_SHA256", "x-apikey" to apiKey)
        return when {
            resp.code == 200 || resp.code == 404 -> true to "VirusTotal Key 校验通过"
            resp.code == 401 || resp.code == 403 -> false to "API Key 无效或权限不足"
            resp.code == 429 -> true to "Key 有效（已触发限速：免费版 4 次/分钟）"
            else -> false to (resp.jsonMessage ?: "HTTP ${resp.code} 校验失败")
        }
    }

    /** 主动上传样本：POST /api/v3/files（multipart "file"） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val resp = Http.postMultipart(
            "$BASE/files", "file", fileName, fileBytes,
            headers = arrayOf("x-apikey" to apiKey)
        )
        return when {
            resp.code == 200 -> UploadResult(
                PlatformId.VIRUSTOTAL, UploadStatus.SUBMITTED,
                "已提交分析（VT 分析数分钟内可查）",
                reportUrl = hashes.sha256?.let { "https://www.virustotal.com/gui/file/$it" }
            )
            resp.code == 401 || resp.code == 403 -> failed("API Key 无效或权限不足")
            resp.code == 429 -> failed("触发限速（免费版 4 次/分、20 次/天）")
            resp.code == 413 -> failed("文件超出大小限制（免费版 32MB）")
            else -> failed(resp.jsonMessage ?: "HTTP ${resp.code} 上传失败")
        }
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.VIRUSTOTAL,
        status = QueryStatus.NOT_FOUND,
        note = "未检出记录"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.VIRUSTOTAL,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.VIRUSTOTAL, UploadStatus.FAILED, msg
    )
}

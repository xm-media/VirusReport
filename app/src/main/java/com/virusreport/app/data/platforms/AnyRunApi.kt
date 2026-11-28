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
import com.virusreport.app.data.optArrOrNull
import com.virusreport.app.data.optObjOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONObject

/**
 * ANY.RUN TI Lookup API
 *
 * 查询: POST https://api.any.run/v1/intelligence/api/search
 *       JSON: {"query": "sha256:\"...\" OR md5:\"...\"", "startDate": "...", "endDate": "..."}
 * 认证: Header  Authorization: {key}（新版 Key 不带前缀）
 * 校验: GET /v1/intelligence/keycheck （不消耗查询配额）
 */
object AnyRunApi {

    private const val BASE = "https://api.any.run/v1/intelligence"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val terms = buildList {
            hashes.sha256?.let { add("sha256:\"$it\"") }
            hashes.sha1?.let { add("sha1:\"$it\"") }
            hashes.md5?.let { add("md5:\"$it\"") }
        }
        if (terms.isEmpty()) return errorResult("缺少哈希")
        val body = JSONObject()
            .put("query", terms.joinToString(" OR "))
            .put("startDate", "2000-01-01")
            .put("endDate", "2099-12-31")

        val resp: HttpResp = Http.postJson("$BASE/api/search", body, "Authorization" to apiKey)
        return when {
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或无权限（需 TI Lookup 订阅）")
            resp.code == 402 -> errorResult("配额不足或需要订阅 TI Lookup")
            resp.code == 429 -> errorResult("触发限速，请稍后重试")
            resp.code != 200 -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
            else -> parse(resp.body ?: return errorResult("空响应"), hashes)
        }
    }

    private fun parse(body: String, input: HashTriple): PlatformResult {
        val root = JSONObject(body)
        val summary = root.optObjOrNull("summary") ?: root

        // threatLevel: 0 = 无数据, 1 = 可疑, 2 = 恶意
        val threatLevel = summary.optInt("threatLevel", -1)
        val tags: List<String> = summary.optArrOrNull("tags")?.let { arr ->
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { it.isNotBlank() } }
        }.orEmpty()
        val relatedFiles = root.optArrOrNull("relatedFiles")
        val file = relatedFiles?.optJSONObject(0)
        val fileHashes = file?.optObjOrNull("hashes")
        val sourceTasks = root.optArrOrNull("sourceTasks")
        val sourceTaskUrl = sourceTasks?.optJSONObject(0)?.strOrNull("related")

        // 无任何数据 → 未收录
        if (threatLevel <= 0 && file == null && tags.isEmpty()) return notFound()

        val verdict = when (threatLevel) {
            2 -> Verdict.MALICIOUS
            1 -> Verdict.SUSPICIOUS
            else -> Verdict.UNKNOWN
        }
        val rowCategory = when (verdict) {
            Verdict.MALICIOUS -> RowCategory.MALICIOUS
            Verdict.SUSPICIOUS -> RowCategory.SUSPICIOUS
            else -> RowCategory.UNDETECTED
        }
        val resultText = when {
            tags.isNotEmpty() && threatLevel > 0 -> tags.joinToString(" / ")
            threatLevel == 2 -> "malicious"
            threatLevel == 1 -> "suspicious"
            else -> "有提交记录，无威胁评级"
        }

        return PlatformResult(
            platform = PlatformId.ANYRUN,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = tags.firstOrNull(),
            fileName = file?.strOrNull("fileName"),
            fileType = file?.strOrNull("fileExtension")?.let { if (it.isNotBlank()) it.removePrefix(".") else null }
                ?.let { "FILE ($it)" },
            firstSeenMs = Fmt.parseDate(summary.strOrNull("firstSeen") ?: summary.strOrNull("lastSeen")),
            sha256 = fileHashes?.strOrNull("sha256") ?: input.sha256,
            sha1 = fileHashes?.strOrNull("sha1") ?: input.sha1,
            md5 = fileHashes?.strOrNull("md5") ?: input.md5,
            detectedCount = if (verdict == Verdict.MALICIOUS) 1 else 0,
            suspiciousCount = if (verdict == Verdict.SUSPICIOUS) 1 else 0,
            totalCount = 1,
            rows = listOf(DetectionRow("ANY.RUN TI", rowCategory, resultText)),
            note = when {
                threatLevel > 0 -> "威胁等级 $threatLevel/2" + if (tags.isNotEmpty()) " · ${tags.take(3).joinToString("/")}" else ""
                else -> "有提交记录"
            },
            reportUrl = sourceTaskUrl
        )
    }

    /** Key 校验：不消耗查询配额 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.get("$BASE/keycheck", "Authorization" to apiKey)
        return when {
            resp.code == 200 -> true to "ANY.RUN Key 校验通过"
            resp.code == 401 || resp.code == 403 -> false to "API Key 无效或无权限"
            else -> false to (resp.jsonMessage ?: "HTTP ${resp.code} 校验失败")
        }
    }

    /** 主动上传样本：POST /v1/analysis（multipart "file"，env_os=windows-10） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val resp = Http.postMultipart(
            "https://api.any.run/v1/analysis", "file", fileName, fileBytes,
            fields = mapOf("env_os" to "windows-10", "opt_timeout" to "60"),
            headers = arrayOf("Authorization" to apiKey)
        )
        return when {
            resp.code == 200 -> {
                val data = resp.jsonObject?.optObjOrNull("data")
                val taskId = data?.strOrNull("taskId")
                    ?: data?.optObjOrNull("analysis")?.strOrNull("taskId")
                UploadResult(
                    PlatformId.ANYRUN, UploadStatus.SUBMITTED,
                    "已提交交互式沙箱（约 1-3 分钟出报告）",
                    reportUrl = taskId?.let { "https://app.any.run/tasks/$it" }
                )
            }
            resp.code == 401 || resp.code == 403 -> failed("API Key 无效或无权限")
            resp.code == 402 -> failed("配额不足或需要付费订阅")
            resp.code == 429 -> failed("触发限速，请稍后重试")
            resp.code == 413 -> failed("文件超出大小限制")
            else -> failed(resp.jsonMessage ?: "HTTP ${resp.code} 上传失败")
        }
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.ANYRUN,
        status = QueryStatus.NOT_FOUND,
        note = "未收录该哈希"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.ANYRUN,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.ANYRUN, UploadStatus.FAILED, msg
    )
}

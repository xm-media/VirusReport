package com.virusreport.app.data.platforms

import com.virusreport.app.data.DetectionRow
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
 * BrewTotal 扫描矩阵开放平台（brew.virusmark.com）API v3
 *
 * 查询: GET https://brew.virusmark.com/api/v3/files/{sha256}（仅支持 SHA-256）
 * 认证: Header  x-apikey: {key}
 * 上传: POST /api/v3/files  multipart "file"（≤64MB，新文件奖励积分）
 * 校验: GET /api/v3/account/usage（免费，返回积分余额）
 */
object BrewTotalApi {

    private const val BASE = "https://brew.virusmark.com/api/v3"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val sha256 = hashes.sha256
            ?: return errorResult("BrewTotal 仅支持 SHA-256 查询，请上传文件或输入 SHA-256")
        val resp: HttpResp = Http.get("$BASE/files/$sha256", "x-apikey" to apiKey)
        return when {
            resp.code == 404 -> notFound()
            resp.code == 401 || resp.code == 403 -> errorResult("API Key 无效或无权限")
            resp.code == 429 -> errorResult("积分不足或触发限速，请稍后重试")
            resp.code == 400 -> errorResult(resp.jsonMessage ?: "SHA-256 格式无效")
            resp.code != 200 -> errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
            else -> parse(resp.body ?: return errorResult("空响应"))
        }
    }

    private fun parse(body: String): PlatformResult {
        val root = JSONObject(body)
        val attrs = root.optObjOrNull("data")?.optObjOrNull("attributes")
            ?: return notFound()

        val stats = attrs.optObjOrNull("last_analysis_stats")
        val malicious = stats?.intOrNull("malicious") ?: 0
        val suspicious = stats?.intOrNull("suspicious") ?: 0
        val undetected = stats?.intOrNull("undetected") ?: 0
        val timeout = stats?.intOrNull("timeout") ?: 0
        val failure = stats?.intOrNull("failure") ?: 0
        val total = malicious + suspicious + undetected + timeout + failure

        val verdict = when {
            malicious > 0 -> Verdict.MALICIOUS
            suspicious > 0 -> Verdict.SUSPICIOUS
            total > 0 -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }

        // 多引擎明细：key 为引擎名，value 含 category/result/engine_name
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
                    "timeout", "failure" -> RowCategory.TIMEOUT
                    else -> RowCategory.UNDETECTED
                }
                val resultText = e.strOrNull("result") ?: when (category) {
                    RowCategory.MALICIOUS -> "malicious"
                    RowCategory.SUSPICIOUS -> "suspicious"
                    RowCategory.TIMEOUT -> "timeout"
                    else -> "undetected"
                }
                rows.add(DetectionRow(engineName, category, resultText))
            }
        }

        val sha256 = attrs.strOrNull("sha256")
        val firstSeen = attrs.longOrNull("first_submission_date")
        return PlatformResult(
            platform = PlatformId.BREWTOTAL,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            fileName = attrs.optArrOrNull("names")?.let { arr ->
                if (arr.length() > 0) arr.optString(0) else null
            },
            fileType = attrs.strOrNull("type_tag"),
            fileSize = attrs.longOrNull("size"),
            firstSeenMs = firstSeen?.let { if (it < 10_000_000_000L) it * 1000 else it },
            sha256 = sha256,
            detectedCount = malicious,
            suspiciousCount = suspicious,
            totalCount = if (total > 0) total else null,
            rows = rows,
            note = if (total > 0) "$malicious / $total 引擎检出" else null
        )
    }

    /** Key 校验：查询账户积分（免费接口） */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.get("$BASE/account/usage", "x-apikey" to apiKey)
        return when {
            resp.code == 200 -> {
                val balance = resp.jsonObject?.optObjOrNull("data")
                    ?.optObjOrNull("attributes")?.optObjOrNull("credits")
                    ?.optDouble("current_balance", -1.0) ?: -1.0
                true to "BrewTotal Key 校验通过" +
                        if (balance >= 0) "（积分：${balance.toInt()}）" else ""
            }
            resp.code == 401 || resp.code == 403 -> false to "API Key 无效"
            else -> false to (resp.jsonMessage ?: "HTTP ${resp.code} 校验失败")
        }
    }

    /** 主动上传样本：POST /api/v3/files（multipart "file"，≤64MB） */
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
        if (resp.code == 200) {
            val status = resp.jsonObject?.optObjOrNull("data")
                ?.optObjOrNull("attributes")?.strOrNull("status")
            return UploadResult(
                PlatformId.BREWTOTAL, UploadStatus.SUBMITTED,
                when (status) {
                    "completed" -> "文件已在库中，可直接查询报告"
                    else -> "已提交多引擎扫描（新文件奖励积分，数分钟可查）"
                }
            )
        }
        return when {
            resp.code == 401 || resp.code == 403 -> failed("API Key 无效或无权限")
            resp.code == 413 -> failed("文件超出大小限制（64MB）")
            resp.code == 429 -> failed("积分不足或触发限速")
            else -> failed(resp.jsonMessage ?: "HTTP ${resp.code} 上传失败")
        }
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.BREWTOTAL,
        status = QueryStatus.NOT_FOUND,
        note = "社区库未收录"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.BREWTOTAL,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.BREWTOTAL, UploadStatus.FAILED, msg
    )
}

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
import org.json.JSONArray
import org.json.JSONObject

/**
 * JoeSandbox Cloud API v2
 *
 * 查询: POST https://jbxcloud.joesecurity.org/api/v2/analysis/search   form: apikey, q={hash}
 *       q 搜索词支持 md5 / sha1 / sha256 / 文件名等
 * 响应: {"errors": [], "data": [ {analysis...} ]}
 * 校验: POST /api/v2/account/info （error code 4 = 无效 Key）
 */
object JoeSandboxApi {

    private const val BASE = "https://jbxcloud.joesecurity.org/api/v2"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val hash = hashes.primary() ?: return errorResult("缺少哈希")
        val resp: HttpResp = Http.postForm(
            "$BASE/analysis/search",
            mapOf("apikey" to apiKey, "q" to hash)
        )
        if (resp.code != 200) {
            return errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
        }
        val obj = resp.jsonObject ?: return errorResult("响应解析失败")
        val errors: JSONArray = obj.optArrOrNull("errors") ?: JSONArray()
        if (errors.length() > 0) {
            val first = errors.optJSONObject(0)
            val msg = first?.strOrNull("message") ?: first?.toString() ?: "未知错误"
            return errorResult(msg)
        }
        val data: JSONArray = obj.optArrOrNull("data") ?: JSONArray()
        if (data.length() == 0) return notFound()
        return parse(data)
    }

    private fun parse(data: JSONArray): PlatformResult {
        val best: JSONObject = pickBest(data)
        val fileinfo = best.optObjOrNull("fileinfo")

        // detection: confirmed(恶意) / suspect(可疑) / clean(干净) / unknown
        val detectionRaw = best.strOrNull("detection")
            ?: best.strOrNull("threat")
            ?: best.strOrNull("detectionresult")
        val score = best.intOrNull("score")
        val verdict = when (detectionRaw?.lowercase()) {
            "confirmed" -> Verdict.MALICIOUS
            "suspect", "suspicious" -> Verdict.SUSPICIOUS
            "clean" -> Verdict.CLEAN
            else -> when {
                score != null && score >= 6 -> Verdict.MALICIOUS
                score != null && score >= 3 -> Verdict.SUSPICIOUS
                detectionRaw == null && score == null -> Verdict.UNKNOWN
                else -> Verdict.CLEAN
            }
        }
        val rowCategory = when (verdict) {
            Verdict.MALICIOUS -> RowCategory.MALICIOUS
            Verdict.SUSPICIOUS -> RowCategory.SUSPICIOUS
            else -> RowCategory.UNDETECTED
        }
        val threatName = best.strOrNull("threatname")
            ?: best.strOrNull("threat_name")
            ?: best.strOrNull("signature")

        val resultText = listOfNotNull(
            detectionRaw?.takeIf { it.isNotBlank() },
            score?.let { "Joe 评分 $it/10" },
            threatName
        ).joinToString(" · ").ifBlank { "sandbox" }

        val sha256 = fileinfo?.strOrNull("sha256") ?: best.strOrNull("sha256")
        val webid = best.strOrNull("webid") ?: best.intOrNull("id")?.toString()
        val firstSeen = Fmt.parseDate(
            best.strOrNull("time") ?: best.strOrNull("timestamp") ?: best.strOrNull("date")
        )

        return PlatformResult(
            platform = PlatformId.JOESANDBOX,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = threatName,
            fileName = fileinfo?.strOrNull("filename") ?: best.strOrNull("filename"),
            fileType = fileinfo?.strOrNull("type"),
            fileSize = fileinfo?.longOrNull("filesize") ?: best.longOrNull("filesize"),
            firstSeenMs = firstSeen,
            sha256 = sha256,
            sha1 = fileinfo?.strOrNull("sha1"),
            md5 = fileinfo?.strOrNull("md5"),
            detectedCount = if (verdict == Verdict.MALICIOUS) 1 else 0,
            suspiciousCount = if (verdict == Verdict.SUSPICIOUS) 1 else 0,
            totalCount = 1,
            rows = listOf(DetectionRow("JoeSandbox", rowCategory, resultText)),
            note = listOfNotNull(
                detectionRaw,
                score?.let { "评分 $it/10" }
            ).joinToString(" · ").ifBlank { null },
            reportUrl = webid?.let { "https://jbxcloud.joesecurity.org/analysis/$it" }
        )
    }

    /** 优先选取 detection 非 unknown 的记录 */
    private fun pickBest(data: JSONArray): JSONObject {
        var best: JSONObject? = null
        for (i in 0 until data.length()) {
            val item = data.optJSONObject(i) ?: continue
            val det = item.strOrNull("detection")?.lowercase()
            if (det == "confirmed" || det == "suspect") return item
            if (best == null) best = item
        }
        return best ?: JSONObject()
    }

    /** Key 校验 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.postForm("$BASE/account/info", mapOf("apikey" to apiKey))
        return when {
            resp.code != 200 -> false to "HTTP ${resp.code} 校验失败"
            else -> {
                val obj = resp.jsonObject ?: return false to "响应解析失败"
                val errors: JSONArray = obj.optArrOrNull("errors") ?: JSONArray()
                if (errors.length() > 0) {
                    val first = errors.optJSONObject(0)
                    false to (first?.strOrNull("message") ?: "API Key 无效")
                } else true to "JoeSandbox Key 校验通过"
            }
        }
    }

    /** 主动上传样本：POST /v2/submission/new（multipart "sample"，accept-tac=1） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val resp = Http.postMultipart(
            "$BASE/submission/new", "sample", fileName, fileBytes,
            fields = mapOf("apikey" to apiKey, "accept-tac" to "1")
        )
        if (resp.code == 200) {
            val obj = resp.jsonObject
            val errors: JSONArray = obj?.optArrOrNull("errors") ?: JSONArray()
            if (errors.length() > 0) {
                val first = errors.optJSONObject(0)
                return failed(first?.strOrNull("message") ?: "上传被拒绝")
            }
            val submissionId = obj?.optObjOrNull("data")?.strOrNull("submission_id")
            return UploadResult(
                PlatformId.JOESANDBOX, UploadStatus.SUBMITTED,
                "已提交分析（Joe Sandbox 通常 5-10 分钟出报告）",
                reportUrl = submissionId?.let { "https://jbxcloud.joesecurity.org/submission/$it" }
            )
        }
        return failed(resp.jsonMessage ?: "HTTP ${resp.code} 上传失败")
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.JOESANDBOX,
        status = QueryStatus.NOT_FOUND,
        note = "无沙箱分析记录"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.JOESANDBOX,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.JOESANDBOX, UploadStatus.FAILED, msg
    )
}

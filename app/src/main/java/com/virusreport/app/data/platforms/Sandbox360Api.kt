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
import com.virusreport.app.data.longOrNull
import com.virusreport.app.data.optArrOrNull
import com.virusreport.app.data.optObjOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONArray
import org.json.JSONObject

/**
 * 360 沙箱云 (ata.360.net) API v2
 *
 * 查询: GET https://ata.360.net/api/v2/task/search?query={hash}
 * 认证: Header  Authorization: Token {api_key}
 * 评分: 0 - 4.9 无风险 / 5.0 - 7.4 可疑 / 7.5 - 10 恶意
 * 增强: 命中任务后调用 /api/v2/task/report/overview/{task_id} 提取检出名 / 签名 / 外联 IOC（失败可忽略）
 */
object Sandbox360Api {

    private const val BASE = "https://ata.360.net/api/v2"
    private const val EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val hash = hashes.primary() ?: return errorResult("缺少哈希")
        val resp: HttpResp = Http.get(
            "$BASE/task/search?query=${Http.urlEncode(hash)}",
            "Authorization" to "Token $apiKey"
        )
        if (resp.code == 401 || resp.code == 403) return errorResult("API Key 无效或认证失败")
        if (resp.code == 429) return errorResult("请求被限速，请稍后重试")
        if (resp.code != 200) return errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")

        val obj = resp.jsonObject ?: return errorResult("响应解析失败")
        if (obj.optInt("code", -1) != 0) {
            return errorResult(obj.strOrNull("message") ?: "接口返回错误")
        }
        val taskList = obj.optObjOrNull("data")?.optArrOrNull("task_list") ?: JSONArray()
        if (taskList.length() == 0) return notFound()
        return parse(taskList, apiKey)
    }

    private suspend fun parse(taskList: JSONArray, apiKey: String): PlatformResult {
        // 优先选择已完成任务
        var task: JSONObject = taskList.optJSONObject(0) ?: JSONObject()
        for (i in 0 until taskList.length()) {
            val t = taskList.optJSONObject(i) ?: continue
            val status = t.strOrNull("status")?.lowercase()
            if (status == "reported" || status == "finished" || status == "success") {
                task = t
                break
            }
        }

        val score = task.doubleOrNull("score") ?: 0.0
        val verdict = when {
            score >= 7.5 -> Verdict.MALICIOUS
            score >= 5.0 -> Verdict.SUSPICIOUS
            score > 0 -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }
        val rowCategory = when (verdict) {
            Verdict.MALICIOUS -> RowCategory.MALICIOUS
            Verdict.SUSPICIOUS -> RowCategory.SUSPICIOUS
            else -> RowCategory.UNDETECTED
        }

        val tags = parseTags(task.opt("tag"))
        val taskId = task.longOrNull("id")?.toString() ?: task.strOrNull("id")

        // best-effort 获取报告概览：检出名 / 签名信息 / 外联 IOC / 行为标签
        val overview = taskId?.let { fetchOverviewInfo(it, apiKey) }
        val vname = overview?.vname

        val resultText = buildString {
            append("沙箱评分 ${fmtScore(score)}/10")
            if (!vname.isNullOrBlank()) append(" · $vname")
            if (tags.isNotEmpty()) append(" · ${tags.joinToString("/")}")
        }

        return PlatformResult(
            platform = PlatformId.SANDBOX360,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = vname ?: tags.firstOrNull(),
            fileName = task.strOrNull("filename"),
            fileType = task.strOrNull("file_type"),
            firstSeenMs = Fmt.parseDate(task.strOrNull("added_on")),
            sha256 = task.strOrNull("sha256"),
            sha1 = task.strOrNull("sha1"),
            md5 = task.strOrNull("md5"),
            detectedCount = if (verdict == Verdict.MALICIOUS) 1 else 0,
            suspiciousCount = if (verdict == Verdict.SUSPICIOUS) 1 else 0,
            totalCount = 1,
            rows = listOf(DetectionRow("360沙箱云", rowCategory, resultText)),
            behaviorTags = (overview?.behaviorTags ?: emptyList()) + tags,
            networkIndicators = overview?.networkIocs ?: emptyList(),
            signatureInfo = overview?.signatureInfo,
            note = "评分 ${fmtScore(score)}/10",
            reportUrl = taskId?.let { "https://ata.360.net/report/index/$it" }
        )
    }

    /** 报告概览 best-effort：检出名 / 签名 / 外联 IOC / 行为标签 */
    private data class OverviewInfo(
        val vname: String?,
        val signatureInfo: String?,
        val networkIocs: List<String>,
        val behaviorTags: List<String>
    )

    private suspend fun fetchOverviewInfo(taskId: String, apiKey: String): OverviewInfo? {
        return runCatching {
            val resp: HttpResp = Http.get(
                "$BASE/task/report/overview/$taskId",
                "Authorization" to "Token $apiKey"
            )
            if (resp.code != 200) return null
            val data = resp.jsonObject?.optObjOrNull("data") ?: return null

            // 检出名
            var vname: String? = null
            val candidates = listOf("zserver", "aiengine", "qvm", "detection")
            for (c in candidates) {
                val node = data.optObjOrNull(c) ?: continue
                val v = node.strOrNull("vname") ?: node.strOrNull("conclusion")
                    ?: node.strOrNull("name") ?: continue
                if (v.isNotBlank() && v != "null") {
                    vname = v
                    break
                }
            }
            if (vname == null) {
                val vnameArr = data.optArrOrNull("vname")
                if (vnameArr != null && vnameArr.length() > 0) vname = vnameArr.optString(0)
            }

            // 签名信息（多个候选字段）
            val sigInfo = data.strOrNull("signature")
                ?: data.strOrNull("sign")
                ?: data.optObjOrNull("signature")?.let { sig ->
                    listOfNotNull(
                        sig.strOrNull("result")?.takeIf { it != "null" },
                        sig.strOrNull("signer")?.takeIf { it != "null" },
                        sig.strOrNull("conclusion")?.takeIf { it != "null" }
                    ).joinToString(" · ").ifBlank { null }
                }

            // 外联 IOC：network 下的 dns/urls/domains（宽松解析）
            val iocs = mutableSetOf<String>()
            data.optObjOrNull("network")?.let { net ->
                listOf("dns", "domains", "urls", "hosts", "ip").forEach { k ->
                    net.optArrOrNull(k)?.let { a ->
                        (0 until a.length()).forEach { i ->
                            val v = a.opt(i)
                            val s = when (v) {
                                is org.json.JSONObject -> v.strOrNull("domain") ?: v.strOrNull("url") ?: v.strOrNull("ip")
                                else -> v?.toString()
                            }
                            if (!s.isNullOrBlank() && s != "null") iocs.add(s)
                        }
                    }
                }
            }
            data.optArrOrNull("dns")?.let { a ->
                (0 until a.length()).forEach { i ->
                    a.opt(i)?.toString()?.takeIf { it.isNotBlank() && it != "null" }?.let { iocs.add(it) }
                }
            }

            // 行为标签
            val behTags = mutableSetOf<String>()
            data.optArrOrNull("tags")?.let { a ->
                (0 until a.length()).mapNotNullTo(behTags) { a.optString(it).takeIf { it.isNotBlank() && it != "null" } }
            }
            parseTags(data.opt("tag")).let { behTags.addAll(it) }

            OverviewInfo(vname, sigInfo, iocs.toList(), behTags.toList())
        }.getOrNull()
    }

    private fun fmtScore(score: Double): String =
        if (score % 1.0 == 0.0) score.toInt().toString() else String.format(java.util.Locale.ROOT, "%.1f", score)

    private fun parseTags(tagObj: Any?): List<String> {
        return when (tagObj) {
            is JSONObject -> tagObj.keys().asSequence()
                .mapNotNull { k -> tagObj.optJSONObject(k)?.strOrNull("name") ?: tagObj.optString(k).takeIf { it.isNotBlank() && it != "null" } ?: k }
                .toList()
            is JSONArray -> (0 until tagObj.length()).mapNotNull { tagObj.optString(it).takeIf { it.isNotBlank() } }
            else -> emptyList()
        }
    }

    /** Key 校验：EICAR 查询 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.get(
            "$BASE/task/search?query=${Http.urlEncode(EICAR_MD5)}",
            "Authorization" to "Token $apiKey"
        )
        return when {
            resp.code == 200 && resp.jsonObject?.optInt("code", -1) == 0 ->
                true to "360沙箱云 Key 校验通过"
            resp.code == 401 || resp.code == 403 -> false to "API Key 无效"
            resp.code == 200 -> false to (resp.jsonObject?.strOrNull("message") ?: "认证失败")
            else -> false to "HTTP ${resp.code} 校验失败"
        }
    }

    /** 主动上传样本：POST /api/v2/task/submit（multipart "file_list"，category=file） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val configMap = org.json.JSONObject().put(fileName, org.json.JSONObject()).toString()
        val resp = Http.postMultipart(
            "$BASE/task/submit", "file_list", fileName, fileBytes,
            fields = mapOf("category" to "file", "config_map" to configMap),
            headers = arrayOf("Authorization" to "Token $apiKey")
        )
        if (resp.code != 200) {
            return failed("HTTP ${resp.code}: ${resp.jsonMessage ?: "上传失败"}")
        }
        val obj = resp.jsonObject ?: return failed("响应解析失败")
        if (obj.optInt("code", -1) != 0) {
            return failed(obj.strOrNull("message") ?: "上传失败")
        }
        // data.task_id 可能为单个或数组
        val data = obj.optObjOrNull("data")
        val taskId: String? = data?.let { d ->
            when (val v = d.opt("task_id")) {
                is org.json.JSONArray -> if (v.length() > 0) v.opt(0).toString() else null
                else -> v?.toString()
            }
        }
        return UploadResult(
            PlatformId.SANDBOX360, UploadStatus.SUBMITTED,
            "已提交沙箱检测（约 2 分钟出报告）",
            reportUrl = taskId?.let { "https://ata.360.net/report/index/$it" }
        )
    }

    private fun notFound() = PlatformResult(
        platform = PlatformId.SANDBOX360,
        status = QueryStatus.NOT_FOUND,
        note = "无检测记录"
    )

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.SANDBOX360,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.SANDBOX360, UploadStatus.FAILED, msg
    )
}

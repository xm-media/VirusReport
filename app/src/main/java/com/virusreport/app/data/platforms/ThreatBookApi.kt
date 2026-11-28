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
import com.virusreport.app.data.optObjOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONObject

/**
 * 微步在线 ThreatBook 文件信誉 API v3
 *
 * 查询: POST https://api.threatbook.cn/v3/file/report   form: apikey, resource={sha256|md5}, lang=zh
 * 校验: 使用 EICAR SHA256 做一次查询（response_code != 0 视为失败）
 */
object ThreatBookApi {

    private const val BASE = "https://api.threatbook.cn/v3/file/report"
    private const val EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    suspend fun query(apiKey: String, hashes: HashTriple): PlatformResult {
        val resource = hashes.sha256 ?: hashes.md5 ?: hashes.sha1
            ?: return errorResult("缺少哈希（微步支持 SHA256 / MD5）")
        val resp: HttpResp = Http.postForm(
            BASE,
            mapOf("apikey" to apiKey, "resource" to resource, "lang" to "zh")
        )
        if (resp.code != 200) {
            return errorResult("HTTP ${resp.code}: ${resp.jsonMessage ?: "请求失败"}")
        }
        val obj = resp.jsonObject ?: return errorResult("响应解析失败")
        val code = obj.optInt("response_code", -1)
        if (code != 0) {
            val msg = obj.strOrNull("verbose_msg") ?: "接口返回错误"
            // 「样本不存在/未查询到」类错误归入未收录，其余归查询失败
            return if (msg.contains("不存在") || msg.contains("未查询") || msg.contains("未入库") ||
                msg.contains("not found", ignoreCase = true)
            ) notFound() else errorResult(msg)
        }
        return parse(obj)
    }

    private fun parse(root: JSONObject): PlatformResult {
        // v3 实际结构：data.summary / data.multiengines（此前直接从根节点取，导致解析恒为空）
        val data = root.optObjOrNull("data") ?: JSONObject()
        val summary = data.optObjOrNull("summary") ?: JSONObject()
        val multi = data.optObjOrNull("multiengines")

        // data 内无任何有效负载 → 视为未收录
        if (summary.length() == 0 && (multi == null || multi.length() == 0)) return notFound()

        // threat_level：summary 优先，multiengines 接口亦携带
        val threatLevel = (summary.strOrNull("threat_level") ?: multi?.strOrNull("threat_level"))?.lowercase()
        val verdict = when (threatLevel) {
            "malicious", "black" -> Verdict.MALICIOUS
            "suspicious", "gray" -> Verdict.SUSPICIOUS
            "clean", "white" -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }

        // 多引擎明细：result / scans 两种 map；value 可能为字符串("safe"/检出名)或对象
        val rows = mutableListOf<DetectionRow>()
        val engines = multi?.optObjOrNull("result") ?: multi?.optObjOrNull("scans")
        if (engines != null) {
            val keys = engines.keys()
            while (keys.hasNext()) {
                val engineKey = keys.next()
                val v = engines.opt(engineKey)
                val (category, text) = when (v) {
                    is JSONObject -> {
                        val t = v.strOrNull("result") ?: v.strOrNull("type") ?: "safe"
                        val risk = (t.isNotBlank() && t != "safe") || v.strOrNull("type")?.lowercase() == "risk"
                        (if (risk) RowCategory.MALICIOUS else RowCategory.UNDETECTED) to t
                    }
                    else -> {
                        val t = v?.toString() ?: "safe"
                        val risk = t.isNotBlank() && t != "safe"
                        (if (risk) RowCategory.MALICIOUS else RowCategory.UNDETECTED) to t
                    }
                }
                rows.add(DetectionRow(engineKey, category, text))
            }
        }

        // 检出统计：multiengines 专用字段 > summary.multi_engines("7/25") > 数行兜底
        val riskCount = multi?.intOrNull("positives")
            ?: summary.strOrNull("multi_engines")?.substringBefore("/")?.trim()?.toIntOrNull()
            ?: rows.count { it.category == RowCategory.MALICIOUS }
        val totalEngines = multi?.intOrNull("total")
            ?: summary.strOrNull("multi_engines")?.substringAfter("/")?.trim()?.toIntOrNull()
            ?: rows.size

        val malwareType = summary.strOrNull("malware_type")
        val malwareFamily = summary.strOrNull("malware_family")
        val threatName = listOfNotNull(
            malwareFamily?.takeIf { it.isNotBlank() },
            malwareType?.takeIf { it.isNotBlank() }
        ).joinToString(" · ").ifBlank { null }

        val sha256 = summary.strOrNull("sample_sha256") ?: summary.strOrNull("sha256")
        val threatScore = summary.intOrNull("threat_score")
        return PlatformResult(
            platform = PlatformId.THREATBOOK,
            status = QueryStatus.SUCCESS,
            verdict = verdict,
            threatName = threatName,
            fileName = summary.strOrNull("file_name"),
            fileType = summary.strOrNull("file_type"),
            fileSize = summary.longOrNull("size"),
            firstSeenMs = Fmt.parseDate(summary.strOrNull("submit_time")),
            sha256 = sha256,
            sha1 = summary.strOrNull("sha1"),
            md5 = summary.strOrNull("md5"),
            detectedCount = riskCount,
            suspiciousCount = 0,
            totalCount = if (totalEngines > 0) totalEngines else null,
            rows = rows,
            note = buildString {
                threatLevel?.let { append(it) }
                if (totalEngines > 0) {
                    if (isNotEmpty()) append(" · ")
                    append("$riskCount / $totalEngines 引擎检出")
                }
                threatScore?.let { append(" · 评分 $it") }
            }.ifBlank { null },
            reportUrl = sha256?.let { "https://x.threatbook.cn/v5/file_detail?sha256=$it" }
        )
    }

    /** Key 校验 */
    suspend fun validate(apiKey: String): Pair<Boolean, String> {
        val resp = Http.postForm(
            BASE,
            mapOf("apikey" to apiKey, "resource" to EICAR_SHA256, "lang" to "zh")
        )
        return when {
            resp.code != 200 -> false to "HTTP ${resp.code} 校验失败"
            else -> {
                val obj = resp.jsonObject ?: return false to "响应解析失败"
                if (obj.optInt("response_code", -1) == 0) {
                    true to "微步在线 Key 校验通过"
                } else {
                    false to (obj.strOrNull("verbose_msg") ?: "API Key 无效")
                }
            }
        }
    }

    /** 主动上传样本：POST /v3/file/upload（multipart "file" + apikey） */
    suspend fun upload(
        apiKey: String,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        val resp = Http.postMultipart(
            "https://api.threatbook.cn/v3/file/upload", "file", fileName, fileBytes,
            fields = mapOf("apikey" to apiKey)
        )
        if (resp.code != 200) {
            return failed("HTTP ${resp.code}: ${resp.jsonMessage ?: "上传失败"}")
        }
        val obj = resp.jsonObject ?: return failed("响应解析失败")
        return if (obj.optInt("response_code", -1) == 0) {
            val data = obj.optObjOrNull("data")
            UploadResult(
                PlatformId.THREATBOOK, UploadStatus.SUBMITTED,
                "已提交云端分析（沙箱报告数分钟后可查）",
                reportUrl = data?.strOrNull("permalink")
                    ?: hashes.sha256?.let { "https://x.threatbook.cn/v5/file_detail?sha256=$it" }
            )
        } else {
            failed(obj.strOrNull("verbose_msg") ?: "上传失败")
        }
    }

    private fun errorResult(msg: String) = PlatformResult(
        platform = PlatformId.THREATBOOK,
        status = QueryStatus.ERROR,
        detail = msg
    )

    private fun notFound() = PlatformResult(
        platform = PlatformId.THREATBOOK,
        status = QueryStatus.NOT_FOUND,
        note = "微步未收录该样本"
    )

    private fun failed(msg: String) = UploadResult(
        PlatformId.THREATBOOK, UploadStatus.FAILED, msg
    )
}

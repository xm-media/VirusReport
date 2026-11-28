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
            return errorResult(msg)
        }
        return parse(obj)
    }

    private fun parse(root: JSONObject): PlatformResult {
        val summary = root.optObjOrNull("summary") ?: JSONObject()
        val multi = root.optObjOrNull("multiengines")

        val verdict = when (summary.strOrNull("threat_level")?.lowercase()) {
            "malicious", "black" -> Verdict.MALICIOUS
            "suspicious", "gray" -> Verdict.SUSPICIOUS
            "clean", "white" -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }

        // 多引擎明细
        val rows = mutableListOf<DetectionRow>()
        val engines = multi?.optObjOrNull("result")
        val engineCount = engines?.length() ?: 0
        if (engines != null) {
            val keys = engines.keys()
            while (keys.hasNext()) {
                val engineKey = keys.next()
                val e = engines.optJSONObject(engineKey) ?: continue
                val isRisk = e.strOrNull("type")?.lowercase() == "risk"
                val resultText = e.strOrNull("result")?.takeIf { it.isNotBlank() }
                    ?: if (isRisk) "risk" else "safe"
                rows.add(
                    DetectionRow(
                        engine = engineKey,
                        category = if (isRisk) RowCategory.MALICIOUS else RowCategory.UNDETECTED,
                        result = resultText
                    )
                )
            }
        }
        val safeCount = multi?.intOrNull("safe") ?: rows.count { it.category == RowCategory.UNDETECTED }
        val riskCount = multi?.intOrNull("risk") ?: rows.count { it.category == RowCategory.MALICIOUS }

        val malwareType = summary.strOrNull("malware_type")
        val malwareFamily = summary.strOrNull("malware_family")
        val threatName = listOfNotNull(
            malwareFamily?.takeIf { it.isNotBlank() },
            malwareType?.takeIf { it.isNotBlank() }
        ).joinToString(" · ").ifBlank { null }

        val sha256 = summary.strOrNull("sample_sha256") ?: summary.strOrNull("sha256")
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
            totalCount = if (rows.isNotEmpty()) rows.size else null,
            rows = rows,
            note = if (rows.isNotEmpty()) "$riskCount / ${rows.size} 引擎检出" else summary.strOrNull("threat_level"),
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

    private fun failed(msg: String) = UploadResult(
        PlatformId.THREATBOOK, UploadStatus.FAILED, msg
    )
}

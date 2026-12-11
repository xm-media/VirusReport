package com.virusreport.app.data

import com.virusreport.app.data.platforms.BrewTotalApi
import com.virusreport.app.data.platforms.HybridAnalysisApi
import com.virusreport.app.data.platforms.MalwareBazaarApi
import com.virusreport.app.data.platforms.Sandbox360Api
import com.virusreport.app.data.platforms.ThreatBookApi
import com.virusreport.app.data.platforms.VirusTotalApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/**
 * 查询引擎：并行调用 6 个平台 API，聚合为一份报告
 */
object QueryEngine {

    private const val PLATFORM_TIMEOUT_MS = 75_000L
    private const val UPLOAD_TIMEOUT_MS = 180_000L

    /** 应用统一硬上限（防 OOM，取各平台最大值） */
    val MAX_UPLOAD_BYTES: Long = Platforms.MAX_GLOBAL_UPLOAD_BYTES

    /**
     * 查询单个平台（含超时与异常兜底），供 ViewModel 逐平台刷新。
     * 免 Key 模式（Beta）开启且未配置 Key 时：VirusTotal 走公开 UI 通道，
     * 其余平台返回「免Key暂不支持」占位结果。
     */
    suspend fun queryPlatform(
        id: PlatformId,
        key: String?,
        input: QueryInput,
        freeKeyMode: Boolean = false
    ): PlatformResult {
        if (key.isNullOrBlank()) {
            if (freeKeyMode && id == PlatformId.VIRUSTOTAL) {
                return try {
                    withTimeout(PLATFORM_TIMEOUT_MS) { VirusTotalApi.queryFree(input.hashes) }
                } catch (e: TimeoutCancellationException) {
                    PlatformResult(id, QueryStatus.ERROR, Verdict.UNKNOWN, detail = "免Key通道查询超时")
                } catch (e: Exception) {
                    PlatformResult(id, QueryStatus.ERROR, Verdict.UNKNOWN, detail = "网络异常: ${e.message?.take(80) ?: e.javaClass.simpleName}")
                }
            }
            val note = if (freeKeyMode) "未配置 Key（免Key模式仅支持 VirusTotal）" else "未配置 API Key"
            return PlatformResult(id, QueryStatus.NOT_CONFIGURED, Verdict.UNKNOWN, note = note)
        }
        val hashes = input.hashes
        return try {
            withTimeout(PLATFORM_TIMEOUT_MS) {
                when (id) {
                    PlatformId.VIRUSTOTAL -> VirusTotalApi.query(key, hashes)
                    PlatformId.MALWAREBAZAAR -> MalwareBazaarApi.query(key, hashes)
                    PlatformId.HYBRIDANALYSIS -> HybridAnalysisApi.query(key, hashes)
                    PlatformId.THREATBOOK -> ThreatBookApi.query(key, hashes)
                    PlatformId.SANDBOX360 -> Sandbox360Api.query(key, hashes)
                    PlatformId.BREWTOTAL -> BrewTotalApi.query(key, hashes)
                }
            }
        } catch (e: TimeoutCancellationException) {
            PlatformResult(id, QueryStatus.ERROR, Verdict.UNKNOWN, detail = "查询超时")
        } catch (e: Exception) {
            val msg = e.message?.take(120) ?: e.javaClass.simpleName
            PlatformResult(id, QueryStatus.ERROR, Verdict.UNKNOWN, detail = "网络异常: $msg")
        }
    }

    /** Key 校验（保存前） */
    suspend fun validateKey(id: PlatformId, key: String): Pair<Boolean, String> =
        withContext(Dispatchers.IO) {
            when (id) {
                PlatformId.VIRUSTOTAL -> VirusTotalApi.validate(key)
                PlatformId.MALWAREBAZAAR -> MalwareBazaarApi.validate(key)
                PlatformId.HYBRIDANALYSIS -> HybridAnalysisApi.validate(key)
                PlatformId.THREATBOOK -> ThreatBookApi.validate(key)
                PlatformId.SANDBOX360 -> Sandbox360Api.validate(key)
                PlatformId.BREWTOTAL -> BrewTotalApi.validate(key)
            }
        }

    /**
     * 上传样本至指定平台（并行调用方自行调度）
     * @param key 平台 API Key（调用前已确认非空）
     * 按各平台实际上限判断：超出该平台上限直接返回失败结果（不影响其他平台）
     */
    suspend fun uploadSample(
        id: PlatformId,
        key: String?,
        fileName: String,
        fileBytes: ByteArray,
        hashes: HashTriple
    ): UploadResult {
        if (key.isNullOrBlank()) {
            return UploadResult(id, UploadStatus.FAILED, "未配置 API Key")
        }
        val limit = Platforms.meta(id).maxUploadBytes
        if (fileBytes.size > limit) {
            val sizeMb = String.format(java.util.Locale.ROOT, "%.1f", fileBytes.size / 1024.0 / 1024.0)
            return UploadResult(
                id, UploadStatus.FAILED,
                "文件 ${sizeMb}MB 超出该平台上限 ${limit / 1024 / 1024}MB"
            )
        }
        return try {
            withTimeout(UPLOAD_TIMEOUT_MS) {
                when (id) {
                    PlatformId.VIRUSTOTAL -> VirusTotalApi.upload(key, fileName, fileBytes, hashes)
                    PlatformId.MALWAREBAZAAR -> MalwareBazaarApi.upload(key, fileName, fileBytes, hashes)
                    PlatformId.HYBRIDANALYSIS -> HybridAnalysisApi.upload(key, fileName, fileBytes, hashes)
                    PlatformId.THREATBOOK -> ThreatBookApi.upload(key, fileName, fileBytes, hashes)
                    PlatformId.SANDBOX360 -> Sandbox360Api.upload(key, fileName, fileBytes, hashes)
                    PlatformId.BREWTOTAL -> BrewTotalApi.upload(key, fileName, fileBytes, hashes)
                }
            }
        } catch (e: TimeoutCancellationException) {
            UploadResult(id, UploadStatus.FAILED, "上传超时")
        } catch (e: Exception) {
            UploadResult(id, UploadStatus.FAILED, "网络异常: ${e.message?.take(80) ?: e.javaClass.simpleName}")
        }
    }

    /** 聚合所有平台结果为一份报告 */
    fun aggregate(input: QueryInput, results: Map<PlatformId, PlatformResult>): AggregatedReport {
        val successful = results.values.filter { it.status == QueryStatus.SUCCESS }

        // ---- 总体结论 ----
        val overall = when {
            successful.any { it.verdict == Verdict.MALICIOUS } -> Verdict.MALICIOUS
            successful.any { it.verdict == Verdict.SUSPICIOUS } -> Verdict.SUSPICIOUS
            successful.any { it.verdict == Verdict.CLEAN } -> Verdict.CLEAN
            else -> Verdict.UNKNOWN
        }

        // ---- 环形图统计：优先 VirusTotal，其次微步多引擎，最后平台投票 ----
        val vt = results[PlatformId.VIRUSTOTAL]
        val tb = results[PlatformId.THREATBOOK]
        var ringDetected = 0
        var ringTotal = 0
        var ringLabel = "多平台投票"
        if (vt?.hasData == true && (vt.totalCount ?: 0) > 0) {
            ringDetected = (vt.detectedCount ?: 0) + (vt.suspiciousCount ?: 0)
            ringTotal = vt.totalCount ?: 0
            ringLabel = "VirusTotal"
        } else if (tb?.hasData == true && (tb.totalCount ?: 0) > 0) {
            ringDetected = tb.detectedCount ?: 0
            ringTotal = tb.totalCount ?: 0
            ringLabel = "微步多引擎"
        } else {
            ringDetected = successful.count { it.verdict == Verdict.MALICIOUS }
            ringTotal = successful.size
            ringLabel = if (ringTotal == 0) "暂无数据" else "多平台投票"
        }

        // ---- 威胁名称（优先级：微步 > VT > MB > HA > 360 > BrewTotal）----
        fun pick(vararg rs: PlatformResult?): String? {
            for (r in rs) {
                val n = r?.threatName
                if (!n.isNullOrBlank() && n != "null") return n
            }
            return null
        }

        val threatName = pick(
            results[PlatformId.THREATBOOK],
            results[PlatformId.VIRUSTOTAL],
            results[PlatformId.MALWAREBAZAAR],
            results[PlatformId.HYBRIDANALYSIS],
            results[PlatformId.SANDBOX360],
            results[PlatformId.BREWTOTAL]
        )

        // ---- 文件元信息 ----
        val fileName = input.localFileName
            ?: listOf(
                results[PlatformId.VIRUSTOTAL],
                results[PlatformId.THREATBOOK],
                results[PlatformId.MALWAREBAZAAR],
                results[PlatformId.HYBRIDANALYSIS],
                results[PlatformId.SANDBOX360],
                results[PlatformId.BREWTOTAL]
            ).firstNotNullOfOrNull { it?.fileName?.takeIf { n -> n.isNotBlank() && n != "null" } }

        val fileType = listOf(
            results[PlatformId.VIRUSTOTAL],
            results[PlatformId.HYBRIDANALYSIS],
            results[PlatformId.THREATBOOK],
            results[PlatformId.MALWAREBAZAAR]
        ).firstNotNullOfOrNull { it?.fileType?.takeIf { t -> t.isNotBlank() && t != "null" } }

        val fileSize = successful.mapNotNull { it.fileSize }.maxOrNull()
            ?: input.localFileSize

        val firstSeenMs = successful.mapNotNull { it.firstSeenMs }.minOrNull()

        val sha256 = input.hashes.sha256
            ?: successful.mapNotNull { it.sha256 }.firstOrNull { it.isNotBlank() }
        val sha1 = input.hashes.sha1
            ?: successful.mapNotNull { it.sha1 }.firstOrNull { it.isNotBlank() }
        val md5 = input.hashes.md5
            ?: successful.mapNotNull { it.md5 }.firstOrNull { it.isNotBlank() }

        // ---- VT 风格统计 ----
        val maliciousCount = vt?.detectedCount ?: 0
        val suspiciousCount = vt?.suspiciousCount ?: 0
        val undetectedCount = successful
            .filter { it.platform == PlatformId.VIRUSTOTAL || it.platform == PlatformId.THREATBOOK }
            .flatMap { it.rows }
            .count { it.category == RowCategory.UNDETECTED || it.category == RowCategory.HARMLESS }
        val harmlessCount = successful.flatMap { it.rows }.count { it.category == RowCategory.HARMLESS }

        // ---- 合并检测明细 ----
        val rows = buildList {
            // 沙箱/情报平台各一条
            results[PlatformId.MALWAREBAZAAR]?.takeIf { it.hasData }?.rows?.forEach { add(it) }
            results[PlatformId.HYBRIDANALYSIS]?.takeIf { it.hasData }?.rows?.forEach { add(it) }
            results[PlatformId.SANDBOX360]?.takeIf { it.hasData }?.rows?.forEach { add(it) }
            results[PlatformId.THREATBOOK]?.takeIf { it.hasData }?.rows?.forEach {
                add(it.copy(engine = "微步 · ${it.engine}"))
            }
            // BrewTotal 多引擎明细（此前聚合遗漏导致不显示）
            results[PlatformId.BREWTOTAL]?.takeIf { it.hasData }?.rows?.forEach {
                add(it.copy(engine = "BrewTotal · ${it.engine}"))
            }
            // VT 全量引擎
            results[PlatformId.VIRUSTOTAL]?.takeIf { it.hasData }?.rows?.forEach { add(it) }
        }.sortedWith(
            compareBy(
                { catOrder(it.category) },
                { it.engine.lowercase() }
            )
        )

        // ---- 行为 / 外联 / 签名 / 类型聚合 ----
        val behaviorTags = successful.flatMap { it.behaviorTags }.distinct().take(24)
        val networkIndicators = successful.flatMap { it.networkIndicators }
            .mapNotNull { it.takeIf { s -> s.isNotBlank() && s != "null" } }
            .distinct().take(24)
        val signatureInfo = successful.firstNotNullOfOrNull { it.signatureInfo }
        val typeLabel = successful.firstNotNullOfOrNull { it.typeLabel }

        return AggregatedReport(
            input = input,
            overallVerdict = overall,
            ringDetected = ringDetected,
            ringTotal = ringTotal,
            ringSourceLabel = ringLabel,
            threatName = threatName,
            fileName = fileName,
            fileType = fileType,
            fileSize = fileSize,
            firstSeenMs = firstSeenMs,
            sha256 = sha256,
            sha1 = sha1,
            md5 = md5,
            maliciousCount = maliciousCount,
            suspiciousCount = suspiciousCount,
            undetectedCount = undetectedCount,
            harmlessCount = harmlessCount,
            rows = rows,
            behaviorTags = behaviorTags,
            networkIndicators = networkIndicators,
            signatureInfo = signatureInfo,
            typeLabel = typeLabel,
            platformResults = results
        )
    }

    private fun catOrder(c: RowCategory): Int = when (c) {
        RowCategory.MALICIOUS -> 0
        RowCategory.SUSPICIOUS -> 1
        RowCategory.UNDETECTED -> 2
        RowCategory.HARMLESS -> 3
        RowCategory.TIMEOUT -> 4
    }
}

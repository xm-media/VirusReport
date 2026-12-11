package com.virusreport.app.data

/**
 * 支持的 6 个威胁情报 / 沙箱平台
 */
enum class PlatformId(val key: String) {
    VIRUSTOTAL("vt"),
    MALWAREBAZAAR("mb"),
    HYBRIDANALYSIS("ha"),
    THREATBOOK("threatbook"),
    SANDBOX360("sandbox360"),
    BREWTOTAL("brewtotal");

    companion object {
        fun fromStorageKey(k: String): PlatformId? = entries.firstOrNull { it.key == k }
    }
}

/** 平台静态元信息：展示名、API Key 领取地址、首字母、品牌色、样本上传上限 */
data class PlatformMeta(
    val id: PlatformId,
    val displayName: String,
    val keyUrl: String,
    val initial: String,
    val colorHex: Long,
    /** 该平台样本上传体积上限（字节） */
    val maxUploadBytes: Long = 32L * 1024 * 1024
)

object Platforms {
    /** 仓库链接（设置页展示） */
    const val REPO_URL = "https://github.com/xm-media/VirusReport"
    /** GitHub Releases API（应用内更新） */
    const val RELEASE_API = "https://api.github.com/repos/xm-media/VirusReport/releases/latest"
    /** 当前版本标记 */
    const val APP_VERSION = "1.5.0-beta"
    /** QQ 交流群号 */
    const val QQ_GROUP = "418916519"

    /** 应用统一硬上限（取各平台最大值，防内存溢出） */
    const val MAX_GLOBAL_UPLOAD_BYTES: Long = 100L * 1024 * 1024

    val all: List<PlatformMeta> = listOf(
        PlatformMeta(PlatformId.VIRUSTOTAL, "VirusTotal", "https://www.virustotal.com/gui/my-apikey", "V", 0xFF3B7DD8, 32L * 1024 * 1024),
        PlatformMeta(PlatformId.MALWAREBAZAAR, "MalwareBazaar", "https://auth.abuse.ch/", "M", 0xFFE23B3B, 50L * 1024 * 1024),
        PlatformMeta(PlatformId.HYBRIDANALYSIS, "HybridAnalysis", "https://www.hybrid-analysis.com/my-profile?tab=%23api-key-tab", "H", 0xFFE8853D, 100L * 1024 * 1024),
        PlatformMeta(PlatformId.THREATBOOK, "微步在线", "https://x.threatbook.cn/v5/myApi", "T", 0xFF1E9BD6, 100L * 1024 * 1024),
        PlatformMeta(PlatformId.SANDBOX360, "360沙箱云", "https://ata.360.net/account/info", "3", 0xFF33A852, 100L * 1024 * 1024),
        PlatformMeta(PlatformId.BREWTOTAL, "BrewTotal", "https://brew.virusmark.com/", "B", 0xFFD97706, 64L * 1024 * 1024)
    )

    fun meta(id: PlatformId): PlatformMeta = all.first { it.id == id }
}

/** 平台结论 */
enum class Verdict { MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN }

/** 平台查询状态 */
enum class QueryStatus { SUCCESS, NOT_FOUND, NOT_CONFIGURED, ERROR, LOADING }

/** 检测明细行结论 */
enum class RowCategory { MALICIOUS, SUSPICIOUS, UNDETECTED, HARMLESS, TIMEOUT }

/** 检测明细行：引擎名 | 结论 | 检测结果 */
data class DetectionRow(
    val engine: String,
    val category: RowCategory,
    val result: String
)

/** 哈希三元组（任一可为空） */
data class HashTriple(
    val md5: String? = null,
    val sha1: String? = null,
    val sha256: String? = null
) {
    fun primary(): String? = sha256 ?: sha1 ?: md5
    fun nonNullHashes(): List<Pair<String, String>> = buildList {
        md5?.let { add("MD5" to it) }
        sha1?.let { add("SHA1" to it) }
        sha256?.let { add("SHA256" to it) }
    }
}

/** 查询输入：来自哈希字符串或本地文件 */
data class QueryInput(
    val hashes: HashTriple,
    val localFileName: String? = null,
    val localFileSize: Long? = null,
    /** 本地文件 Uri（持久化授权后可再次读取，用于样本上传） */
    val localFileUri: String? = null
)

/** 单平台查询结果 */
data class PlatformResult(
    val platform: PlatformId,
    val status: QueryStatus,
    val verdict: Verdict = Verdict.UNKNOWN,
    /** 汇总时使用的威胁名称（家族 / 签名 / 标签） */
    val threatName: String? = null,
    val fileName: String? = null,
    val fileType: String? = null,
    val fileSize: Long? = null,
    /** 首见时间（epoch 毫秒） */
    val firstSeenMs: Long? = null,
    val sha256: String? = null,
    val sha1: String? = null,
    val md5: String? = null,
    /** 检出数 / 引擎总数（用于环形图，主要来自 VT / 微步） */
    val detectedCount: Int? = null,
    val suspiciousCount: Int? = null,
    val totalCount: Int? = null,
    /** 多引擎检测明细 */
    val rows: List<DetectionRow> = emptyList(),
    /** 动态行为标签（MB tags、HA classification_tags、VT tags） */
    val behaviorTags: List<String> = emptyList(),
    /** 外联指标（域名 / IP / URL） */
    val networkIndicators: List<String> = emptyList(),
    /** 数字签名信息（已签名 / 未签名及签名者） */
    val signatureInfo: String? = null,
    /** 恶意软件类型（trojan / ransomware 等，来自 VT popular_threat_category 等） */
    val typeLabel: String? = null,
    /** Chip 下方的补充说明 */
    val note: String? = null,
    /** 平台 Web 报告链接 */
    val reportUrl: String? = null,
    /** 失败原因 / 额外信息 */
    val detail: String? = null
) {
    val hasData: Boolean get() = status == QueryStatus.SUCCESS
}

/** 上传提交状态 */
enum class UploadStatus { SUBMITTED, FAILED }

/** 单平台样本上传结果 */
data class UploadResult(
    val platform: PlatformId,
    val status: UploadStatus,
    val detail: String? = null,
    val reportUrl: String? = null
)

/** 聚合后的完整报告 */
data class AggregatedReport(
    val input: QueryInput,
    val overallVerdict: Verdict,
    /** 环形图：检出 / 总数 */
    val ringDetected: Int,
    val ringTotal: Int,
    val ringSourceLabel: String,
    val threatName: String?,
    val fileName: String?,
    val fileType: String?,
    val fileSize: Long?,
    val firstSeenMs: Long?,
    val sha256: String?,
    val sha1: String?,
    val md5: String?,
    /** 综合统计（VT 风格） */
    val maliciousCount: Int,
    val suspiciousCount: Int,
    val undetectedCount: Int,
    val harmlessCount: Int,
    /** 合并后的检测明细 */
    val rows: List<DetectionRow>,
    /** 合并后的动态行为标签 */
    val behaviorTags: List<String>,
    /** 合并后的外联指标 */
    val networkIndicators: List<String>,
    /** 数字签名信息（任一平台返回） */
    val signatureInfo: String?,
    /** 恶意软件类型标签 */
    val typeLabel: String?,
    /** 各平台结果（含失败/未配置） */
    val platformResults: Map<PlatformId, PlatformResult>
)

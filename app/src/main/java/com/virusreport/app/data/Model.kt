package com.virusreport.app.data

/**
 * 支持的 7 个威胁情报 / 沙箱平台
 */
enum class PlatformId(val key: String) {
    VIRUSTOTAL("vt"),
    MALWAREBAZAAR("mb"),
    HYBRIDANALYSIS("ha"),
    JOESANDBOX("joe"),
    ANYRUN("anyrun"),
    THREATBOOK("threatbook"),
    SANDBOX360("sandbox360");

    companion object {
        fun fromStorageKey(k: String): PlatformId? = entries.firstOrNull { it.key == k }
    }
}

/** 平台静态元信息：展示名、API Key 领取地址、首字母、品牌色 */
data class PlatformMeta(
    val id: PlatformId,
    val displayName: String,
    val keyUrl: String,
    val initial: String,
    val colorHex: Long
)

object Platforms {
    /** 仓库链接（设置页展示） */
    const val REPO_URL = "https://github.com/xm-media/VirusReport"
    /** 当前版本标记 */
    const val APP_VERSION = "1.2.0-beta"

    val all: List<PlatformMeta> = listOf(
        PlatformMeta(PlatformId.VIRUSTOTAL, "VirusTotal", "https://www.virustotal.com/gui/my-apikey", "V", 0xFF3B7DD8),
        PlatformMeta(PlatformId.MALWAREBAZAAR, "MalwareBazaar", "https://auth.abuse.ch/", "M", 0xFFE23B3B),
        PlatformMeta(PlatformId.HYBRIDANALYSIS, "HybridAnalysis", "https://www.hybrid-analysis.com/my-profile?tab=%23api-key-tab", "H", 0xFFE8853D),
        PlatformMeta(PlatformId.JOESANDBOX, "JoeSandbox", "https://jbxcloud.joesecurity.org/user/settings", "J", 0xFF2FA5A0),
        PlatformMeta(PlatformId.ANYRUN, "ANY.RUN", "https://app.any.run/profile", "A", 0xFF5865F2),
        PlatformMeta(PlatformId.THREATBOOK, "微步在线", "https://x.threatbook.cn/v5/myApi", "T", 0xFF1E9BD6),
        PlatformMeta(PlatformId.SANDBOX360, "360沙箱云", "https://ata.360.net/account/info", "3", 0xFF33A852)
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
    /** 各平台结果（含失败/未配置） */
    val platformResults: Map<PlatformId, PlatformResult>
)

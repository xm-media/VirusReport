package com.virusreport.app.data

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * 通用工具：哈希格式校验、文件大小格式化、多格式时间解析
 */
object Fmt {

    /** 校验哈希格式，返回类型描述 */
    fun hashType(input: String): String? {
        val s = input.trim()
        if (s.length == 32 && s.matches(Regex("^[0-9a-fA-F]{32}$"))) return "MD5"
        if (s.length == 40 && s.matches(Regex("^[0-9a-fA-F]{40}$"))) return "SHA1"
        if (s.length == 64 && s.matches(Regex("^[0-9a-fA-F]{64}$"))) return "SHA256"
        return null
    }

    /** 根据长度构建哈希三元组 */
    fun hashTriple(input: String): HashTriple? {
        val s = input.trim().lowercase(Locale.ROOT)
        return when (hashType(s)) {
            "MD5" -> HashTriple(md5 = s)
            "SHA1" -> HashTriple(sha1 = s)
            "SHA256" -> HashTriple(sha256 = s)
            else -> null
        }
    }

    fun formatSize(bytes: Long?): String? = when {
        bytes == null || bytes < 0 -> null
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0)
        bytes < 1024L * 1024 * 1024 -> String.format(Locale.ROOT, "%.1f MB", bytes / 1024.0 / 1024.0)
        else -> String.format(Locale.ROOT, "%.2f GB", bytes / 1024.0 / 1024.0 / 1024.0)
    }

    private val datePatterns = listOf(
        "yyyy-MM-dd HH:mm:ss",
        "yyyy-MM-dd HH:mm:ss.SSS",
        "yyyy-MM-dd'T'HH:mm:ss",
        "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.SSSZ",
        "yyyy-MM-dd'T'HH:mm:ssZ",
        "yyyy-MM-dd"
    )

    /** 解析各平台日期字符串为 epoch 毫秒（失败返回 null） */
    fun parseDate(raw: String?): Long? {
        if (raw.isNullOrBlank()) return null
        val s = raw.trim().removeSuffix(" UTC").trim()
        for (p in datePatterns) {
            try {
                val fmt = SimpleDateFormat(p, Locale.ROOT)
                fmt.timeZone = TimeZone.getTimeZone("UTC")
                val d = fmt.parse(s) ?: continue
                return d.time
            } catch (_: Exception) {
            }
        }
        return null
    }

    /** epoch 毫秒 → 展示文本（UTC） */
    fun formatTime(ms: Long?): String? {
        if (ms == null || ms <= 0) return null
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.ROOT)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date(ms))
    }
}

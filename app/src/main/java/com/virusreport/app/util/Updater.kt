package com.virusreport.app.util

import com.virusreport.app.data.Http
import com.virusreport.app.data.HttpResp
import com.virusreport.app.data.Platforms
import com.virusreport.app.data.optArrOrNull
import com.virusreport.app.data.optObjOrNull
import com.virusreport.app.data.strOrNull
import org.json.JSONObject

/**
 * 应用内更新：从 GitHub Releases 获取最新版本
 *
 * 仓库为公开仓库时直接可用；私有仓库匿名 API 返回 404，
 * 此时回退为提示用户到 Releases 页面查看。
 */
object Updater {

    data class ReleaseInfo(
        val tagName: String,
        val name: String?,
        val body: String?,
        val apkUrl: String?,
        val apkSize: Long?,
        val pageUrl: String
    ) {
        /** 与当前版本比较：>0 表示远端更新 */
        fun isNewerThan(current: String): Boolean =
            compareVersions(tagName.removePrefix("v"), current) > 0
    }

    suspend fun fetchLatest(): Result<ReleaseInfo> = runCatching {
        val resp: HttpResp = Http.get(
            Platforms.RELEASE_API,
            "Accept" to "application/vnd.github+json",
            "User-Agent" to "VirusReport-App"
        )
        if (resp.code != 200) {
            error("HTTP ${resp.code}")
        }
        val obj = resp.jsonObject ?: error("响应解析失败")
        val tagName = obj.strOrNull("tag_name") ?: error("缺少 tag_name")
        var apkUrl: String? = null
        var apkSize: Long? = null
        obj.optArrOrNull("assets")?.let { arr ->
            for (i in 0 until arr.length()) {
                val a = arr.optJSONObject(i) ?: continue
                val name = a.strOrNull("name") ?: ""
                if (name.endsWith(".apk", ignoreCase = true)) {
                    apkUrl = a.strOrNull("browser_download_url")
                    apkSize = if (a.has("size")) a.optLong("size", -1L).takeIf { it > 0 } else null
                    break
                }
            }
        }
        ReleaseInfo(
            tagName = tagName,
            name = obj.strOrNull("name"),
            body = obj.strOrNull("body"),
            apkUrl = apkUrl,
            apkSize = apkSize,
            pageUrl = obj.strOrNull("html_url") ?: "${Platforms.REPO_URL}/releases"
        )
    }

    /** 语义化版本比较（忽略 -beta 等后缀）：1.10.0 > 1.9.0 */
    fun compareVersions(a: String, b: String): Int {
        val pa = a.split("-", "_", ".")
        val pb = b.split("-", "_", ".")
        val n = maxOf(pa.size, pb.size)
        for (i in 0 until n) {
            val x = pa.getOrNull(i)?.toIntOrNull() ?: 0
            val y = pb.getOrNull(i)?.toIntOrNull() ?: 0
            if (x != y) return x.compareTo(y)
        }
        return 0
    }
}

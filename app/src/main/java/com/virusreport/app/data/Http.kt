package com.virusreport.app.data

import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** HTTP 响应封装：状态码 + 响应体 */
class HttpResp(val code: Int, val body: String?) {
    val jsonObject: JSONObject? get() = body?.let { runCatching { JSONObject(it) }.getOrNull() }
    val jsonArray: JSONArray? get() = body?.let { runCatching { JSONArray(it) }.getOrNull() }
    val jsonMessage: String?
        get() = jsonObject?.let { obj ->
            when {
                obj.has("error") && obj.optJSONObject("error") != null -> {
                    // 标准 {error:{code,message}} 结构（BrewTotal 等）
                    val e = obj.optJSONObject("error")
                    listOfNotNull(
                        e?.optString("message")?.takeIf { it.isNotBlank() },
                        e?.optString("code")?.takeIf { it.isNotBlank() && it != "null" }
                    ).joinToString(" ")
                }
                obj.has("error") -> obj.optString("error")
                // HybridAnalysis 等使用 errorMessage 字段
                obj.has("errorMessage") -> obj.optString("errorMessage")
                obj.has("verbose_msg") -> obj.optString("verbose_msg")
                obj.has("message") -> obj.optString("message")
                else -> null
            }?.takeIf { it.isNotBlank() && it != "null" }
        }
}

/**
 * 全局 OkHttp 单例。
 * 各平台 API 均为 HTTPS，超时设置兼顾沙箱类接口的响应速度。
 */
object Http {
    val JSON = "application/json; charset=utf-8".toMediaType()
    val FORM = "application/x-www-form-urlencoded".toMediaType()

    val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .callTimeout(60, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    suspend fun execute(request: Request): HttpResp =
        suspendCancellableCoroutine { cont ->
            client.newCall(request).enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) cont.resumeWithException(e)
                }

                override fun onResponse(call: Call, response: Response) {
                    response.use {
                        val body = runCatching { it.body?.string() }.getOrNull()
                        if (cont.isActive) cont.resume(HttpResp(it.code, body))
                    }
                }
            })
        }

    suspend fun get(url: String, vararg headers: Pair<String, String>): HttpResp =
        execute(buildRequest(url, headers).get().build())

    suspend fun postJson(url: String, json: JSONObject, vararg headers: Pair<String, String>): HttpResp =
        execute(buildRequest(url, headers).post(json.toString().toRequestBody(JSON)).build())

    /** 表单 POST：params 以 application/x-www-form-urlencoded 提交 */
    suspend fun postForm(url: String, params: Map<String, String>, vararg headers: Pair<String, String>): HttpResp {
        val bodyStr = params.entries.joinToString("&") { (k, v) ->
            urlEncode(k) + "=" + urlEncode(v)
        }
        return execute(buildRequest(url, headers).post(bodyStr.toRequestBody(FORM)).build())
    }

    /**
     * multipart/form-data 文件上传（样本提交至各平台）
     * @param fileField 文件表单字段名（VT/HA/TB/MB/BrewTotal=“file”，360=“file_list”）
     */
    suspend fun postMultipart(
        url: String,
        fileField: String,
        fileName: String,
        fileBytes: ByteArray,
        fields: Map<String, String> = emptyMap(),
        vararg headers: Pair<String, String>
    ): HttpResp {
        val fileBody = fileBytes.toRequestBody(OCTET_STREAM)
        val body = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .apply {
                fields.forEach { (k, v) -> addFormDataPart(k, v) }
                addFormDataPart(fileField, fileName, fileBody)
            }
            .build()
        return execute(buildRequest(url, headers).post(body).build())
    }

    private val OCTET_STREAM = "application/octet-stream".toMediaType()

    private fun buildRequest(url: String, headers: Array<out Pair<String, String>>): Request.Builder {
        val b = Request.Builder().url(url)
            .header("User-Agent", "VirusReport/1.0 Android")
            .header("Accept", "application/json")
        headers.forEach { (k, v) -> b.header(k, v) }
        return b
    }

    fun urlEncode(s: String): String = java.net.URLEncoder.encode(s, "UTF-8")
}

/** org.json 便捷扩展 */
fun JSONObject?.optObjOrNull(name: String): JSONObject? = this?.takeIf { it.has(name) }?.optJSONObject(name)

fun JSONObject?.optArrOrNull(name: String): JSONArray? = this?.takeIf { it.has(name) }?.optJSONArray(name)

fun JSONObject.strOrNull(name: String): String? {
    if (!has(name)) return null
    return runCatching { optString(name, "") }.getOrNull()?.takeIf { it.isNotBlank() && it != "null" }
}

fun JSONObject.longOrNull(name: String): Long? {
    if (!has(name)) return null
    return runCatching { optLong(name, -1L) }.getOrNull()?.takeIf { it >= 0 }
}

fun JSONObject.intOrNull(name: String): Int? {
    if (!has(name)) return null
    return runCatching { optInt(name, -1) }.getOrNull()?.takeIf { it >= 0 }
}

fun JSONObject.doubleOrNull(name: String): Double? {
    if (!has(name)) return null
    return runCatching { optDouble(name, -1.0) }.getOrNull()?.takeIf { !it.isNaN() && it >= 0 }
}

package com.virusreport.app.data

import android.content.ContentResolver
import android.net.Uri
import java.security.MessageDigest

/**
 * 文件哈希计算：流式读取，一次性计算 MD5 / SHA1 / SHA256
 */
object HashUtils {

    data class FileHashResult(
        val hashes: HashTriple,
        val fileName: String?,
        val fileSize: Long
    )

    fun compute(resolver: ContentResolver, uri: Uri): FileHashResult? {
        return try {
            resolver.openInputStream(uri)?.use { stream ->
                val md5 = MessageDigest.getInstance("MD5")
                val sha1 = MessageDigest.getInstance("SHA1")
                val sha256 = MessageDigest.getInstance("SHA256")
                val buf = ByteArray(1024 * 512)
                var total = 0L
                while (true) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    if (n > 0) {
                        md5.update(buf, 0, n)
                        sha1.update(buf, 0, n)
                        sha256.update(buf, 0, n)
                        total += n
                    }
                }
                val name = queryFileName(resolver, uri)
                FileHashResult(
                    hashes = HashTriple(
                        md5 = md5.digest().toHex(),
                        sha1 = sha1.digest().toHex(),
                        sha256 = sha256.digest().toHex()
                    ),
                    fileName = name,
                    fileSize = total
                )
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun queryFileName(resolver: ContentResolver, uri: Uri): String? {
        return runCatching {
            resolver.query(uri, null, null, null, null)?.use { c ->
                val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
            }
        }.getOrNull()
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}

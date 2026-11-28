package com.virusreport.app.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * API Key 安全存储：使用 EncryptedSharedPreferences（AES256 加密）。
 * API Key 属于敏感凭据，只保存在应用私有加密存储中，不参与备份。
 */
class ApiKeyStore private constructor(context: Context) {

    private val prefs: SharedPreferences by lazy {
        val masterKey = MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context.applicationContext,
            "virus_report_api_keys",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    fun get(id: PlatformId): String? =
        prefs.getString(id.key, null)?.takeIf { it.isNotBlank() }

    fun save(id: PlatformId, key: String) {
        prefs.edit().putString(id.key, key.trim()).apply()
    }

    fun remove(id: PlatformId) {
        prefs.edit().remove(id.key).apply()
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }

    fun configuredCount(): Int = PlatformId.entries.count { get(it) != null }

    fun isConfigured(id: PlatformId): Boolean = !get(id).isNullOrBlank()

    /* ------------------ 备份 / 还原 ------------------ */

    /** 导出全部已配置 Key 为备份 JSON（明文，请提醒用户妥善保管） */
    fun exportBackupJson(): String {
        val keys = org.json.JSONObject()
        PlatformId.entries.forEach { pid ->
            get(pid)?.let { keys.put(pid.key, it) }
        }
        val root = org.json.JSONObject()
            .put("app", "VirusReport")
            .put("version", 1)
            .put("exportedAt", System.currentTimeMillis())
            .put("keys", keys)
        return root.toString(2)
    }

    /**
     * 从备份 JSON 导入 Key（合并写入，不覆盖未在备份中出现的现有 Key）
     * @return 导入的 Key 数量；格式非法返回 -1
     */
    fun importBackupJson(json: String): Int {
        return try {
            val root = org.json.JSONObject(json)
            val keys = root.optJSONObject("keys") ?: return -1
            var count = 0
            val it = keys.keys()
            while (it.hasNext()) {
                val storageKey = it.next()
                val pid = PlatformId.fromStorageKey(storageKey) ?: continue
                val value = keys.optString(storageKey).trim()
                if (value.isNotBlank()) {
                    save(pid, value)
                    count++
                }
            }
            count
        } catch (e: Exception) {
            -1
        }
    }

    companion object {
        @Volatile
        private var instance: ApiKeyStore? = null

        fun get(context: Context): ApiKeyStore =
            instance ?: synchronized(this) {
                instance ?: ApiKeyStore(context.applicationContext).also { instance = it }
            }
    }
}

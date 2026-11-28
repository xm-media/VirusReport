package com.virusreport.app.data

import android.content.Context
import android.content.SharedPreferences

/**
 * 应用普通偏好设置（非敏感项）：免 Key 模式开关等
 */
class AppPrefs private constructor(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("virus_report_prefs", Context.MODE_PRIVATE)

    /** 免 API Key 查询模式（Beta）：默认关闭 */
    var freeKeyMode: Boolean
        get() = prefs.getBoolean(PREF_FREE_KEY, false)
        set(value) = prefs.edit().putBoolean(PREF_FREE_KEY, value).apply()

    companion object {
        private const val PREF_FREE_KEY = "free_key_mode"

        @Volatile
        private var instance: AppPrefs? = null

        fun get(context: Context): AppPrefs =
            instance ?: synchronized(this) {
                instance ?: AppPrefs(context.applicationContext).also { instance = it }
            }
    }
}

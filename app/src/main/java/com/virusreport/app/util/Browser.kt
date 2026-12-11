package com.virusreport.app.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.browser.customtabs.CustomTabsIntent

/** 打开 Chrome Custom Tabs（应用内浏览器） */
fun openInCustomTab(context: Context, url: String) {
    runCatching {
        CustomTabsIntent.Builder()
            .setShowTitle(true)
            .build()
            .launchUrl(context, Uri.parse(url))
    }.onFailure {
        // 回退到系统浏览器
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }
    }
}

/** 复制文本到剪贴板并 Toast 提示 */
fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "已复制$label", Toast.LENGTH_SHORT).show()
}

/**
 * 加入 QQ 交流群：复制群号 + 尝试拉起 QQ。
 * 无公开通用加群 scheme，群号复制后在 QQ 中搜索加入最可靠。
 */
fun joinQQGroup(context: Context, groupNumber: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("QQ群号", groupNumber))
    val launched = runCatching {
        val intent = context.packageManager.getLaunchIntentForPackage("com.tencent.mobileqq")
        if (intent != null) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        } else false
    }.getOrDefault(false)
    val hint = if (launched) "群号 $groupNumber 已复制，请在 QQ 中搜索加入" else "未安装 QQ；群号 $groupNumber 已复制"
    Toast.makeText(context, hint, Toast.LENGTH_LONG).show()
}

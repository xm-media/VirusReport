package com.virusreport.app.ui.settings

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.virusreport.app.App
import com.virusreport.app.data.ApiKeyStore
import com.virusreport.app.data.AppPrefs
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.QueryEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 设置页状态：各平台 Key 配置情况、校验中状态、免Key模式（Beta）、一次性 Toast 事件
 */
class SettingsViewModel(app: Application) : AndroidViewModel(app) {

    data class UiState(
        val configured: Set<PlatformId> = emptySet(),
        val validating: Set<PlatformId> = emptySet(),
        val freeKeyMode: Boolean = false,
        val exporting: Boolean = false
    )

    private val store: ApiKeyStore = (app as App).keyStore
    private val prefs: AppPrefs = AppPrefs.get(app)

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    /** 一次性消息（Toast） */
    private val _events = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val events: SharedFlow<String> = _events.asSharedFlow()

    init {
        refresh()
    }

    fun refresh() {
        _uiState.update {
            it.copy(
                configured = PlatformId.entries.filterTo(mutableSetOf()) { pid -> store.isConfigured(pid) },
                freeKeyMode = prefs.freeKeyMode
            )
        }
    }

    /** 免 Key 模式开关（Beta） */
    fun setFreeKeyMode(enabled: Boolean) {
        prefs.freeKeyMode = enabled
        _uiState.update { it.copy(freeKeyMode = enabled) }
        viewModelScope.launch {
            _events.emit(if (enabled) "已开启免Key查询（Beta）：未配置 Key 的 VirusTotal 走公开通道" else "已关闭免Key查询")
        }
    }

    /** 校验并保存：只有校验通过才持久化，失败保留输入 */
    fun validateAndSave(platform: PlatformId, apiKey: String) {
        val key = apiKey.trim()
        if (key.isEmpty()) {
            viewModelScope.launch { _events.emit("请输入 ${platform.displayName()} 的 API Key") }
            return
        }
        if (_uiState.value.validating.contains(platform)) return
        _uiState.update { it.copy(validating = it.validating + platform) }
        viewModelScope.launch {
            val (ok, message) = runCatching {
                QueryEngine.validateKey(platform, key)
            }.getOrElse { false to (it.message ?: "网络异常，校验失败") }
            if (ok) {
                store.save(platform, key)
                _uiState.update { it.copy(configured = it.configured + platform) }
                _events.emit("$message，已保存")
            } else {
                _events.emit(message)
            }
            _uiState.update { it.copy(validating = it.validating - platform) }
        }
    }

    /** 清除单个平台 Key */
    fun removeKey(platform: PlatformId) {
        store.remove(platform)
        _uiState.update { it.copy(configured = it.configured - platform) }
        viewModelScope.launch { _events.emit("已清除 ${platform.displayName()} 的 Key") }
    }

    /** 清除全部 */
    fun clearAll() {
        store.clearAll()
        _uiState.update { it.copy(configured = emptySet()) }
        viewModelScope.launch { _events.emit("已清除全部密钥") }
    }

    /* ------------------ 备份 / 还原 ------------------ */

    /**
     * 导出备份：通过系统 SAF 保存 JSON 文件
     * @return 成功与否（结果通过 events 通知）
     */
    fun exportBackup(uri: Uri) {
        if (_uiState.value.exporting) return
        if (_uiState.value.configured.isEmpty()) {
            viewModelScope.launch { _events.emit("当前没有已配置的 Key，无需备份") }
            return
        }
        _uiState.update { it.copy(exporting = true) }
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    val json = store.exportBackupJson()
                    getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(Charsets.UTF_8))
                    } ?: return@runCatching false
                    true
                }.getOrDefault(false)
            }
            _events.emit(if (ok) "备份已导出（JSON 明文，请妥善保管）" else "导出失败，请重试")
            _uiState.update { it.copy(exporting = false) }
        }
    }

    /** 从 SAF 选中的文件导入备份 */
    fun importBackup(uri: Uri) {
        viewModelScope.launch {
            val count = withContext(Dispatchers.IO) {
                runCatching {
                    val json = getApplication<Application>().contentResolver.openInputStream(uri)
                        ?.use { it.readBytes().toString(Charsets.UTF_8) }
                        ?: return@runCatching -1
                    store.importBackupJson(json)
                }.getOrDefault(-1)
            }
            when {
                count > 0 -> {
                    refresh()
                    _events.emit("还原成功：导入 $count 个 API Key")
                }
                count == 0 -> _events.emit("备份文件中没有可用的 Key")
                else -> _events.emit("还原失败：文件格式不正确")
            }
        }
    }
}

private fun PlatformId.displayName(): String = com.virusreport.app.data.Platforms.all
    .firstOrNull { it.id == this }?.displayName ?: name

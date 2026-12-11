package com.virusreport.app.ui.home

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.virusreport.app.App
import com.virusreport.app.data.AggregatedReport
import com.virusreport.app.data.Fmt
import com.virusreport.app.data.HashUtils
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.PlatformResult
import com.virusreport.app.data.QueryEngine
import com.virusreport.app.data.QueryInput
import com.virusreport.app.data.UploadResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * 主页状态机：
 * Idle → Hashing(文件) → Querying(逐平台回填) → Done / Failed
 * Done 且文件未检出时可触发 Upload：Uploading → UploadDone / UploadFailed
 */
class HomeViewModel(app: Application) : AndroidViewModel(app) {

    sealed interface UiState {
        data object Idle : UiState
        data class Hashing(val fileName: String?) : UiState
        data class Querying(val input: QueryInput) : UiState
        data class Done(val report: AggregatedReport) : UiState
        data class Failed(val message: String) : UiState
    }

    /** 样本上传状态机 */
    sealed interface UploadState {
        data object Idle : UploadState
        data class Uploading(val total: Int, val done: Int) : UploadState
        data class Done(val results: Map<PlatformId, UploadResult>) : UploadState
        data class Failed(val message: String) : UploadState
    }

    private val _uiState = MutableStateFlow<UiState>(UiState.Idle)
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    private val _uploadState = MutableStateFlow<UploadState>(UploadState.Idle)
    val uploadState: StateFlow<UploadState> = _uploadState.asStateFlow()

    /** 已配置 API Key 的平台集合（上传卡片候选过滤：有 Key 才能上传样本） */
    private val _configuredKeyIds = MutableStateFlow<Set<PlatformId>>(emptySet())
    val configuredKeyIds: StateFlow<Set<PlatformId>> = _configuredKeyIds.asStateFlow()

    /** 各平台结果，查询过程中实时回填（用于逐平台展示进度） */
    private val _platformResults = MutableStateFlow<Map<PlatformId, PlatformResult>>(emptyMap())
    val platformResults: StateFlow<Map<PlatformId, PlatformResult>> = _platformResults.asStateFlow()

    val busy: Boolean
        get() = _uiState.value is UiState.Hashing || _uiState.value is UiState.Querying

    val uploading: Boolean
        get() = _uploadState.value is UploadState.Uploading

    /** 最近一次查询输入（重查 / 上传用） */
    private var lastInput: QueryInput? = null

    private val keyStore: com.virusreport.app.data.ApiKeyStore
        get() = (getApplication<Application>() as App).keyStore

    private val appPrefs: com.virusreport.app.data.AppPrefs
        get() = com.virusreport.app.data.AppPrefs.get(getApplication())

    /** 哈希文本查询 */
    fun submitHash(input: String) {
        if (busy) return
        val triple = Fmt.hashTriple(input)
        if (triple == null) {
            _uiState.value = UiState.Failed("哈希格式不正确：请输入 32 位 MD5 / 40 位 SHA1 / 64 位 SHA256（十六进制）")
            return
        }
        startQuery(QueryInput(hashes = triple))
    }

    /** 选择文件 → 计算哈希 → 查询（并持久化文件 Uri 供上传） */
    fun submitFile(uri: Uri) {
        if (busy) return
        viewModelScope.launch {
            _uiState.value = UiState.Hashing(null)
            // 持久化读权限：供「上传样本」阶段再次读取文件
            runCatching {
                getApplication<Application>().contentResolver
                    .takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val result = withContext(Dispatchers.IO) {
                HashUtils.compute(getApplication<Application>().contentResolver, uri)
            }
            if (result == null) {
                _uiState.value = UiState.Failed("文件读取失败，请重试")
                return@launch
            }
            _uiState.value = UiState.Hashing(result.fileName)
            startQuery(
                QueryInput(
                    hashes = result.hashes,
                    localFileName = result.fileName,
                    localFileSize = result.fileSize,
                    localFileUri = uri.toString()
                )
            )
        }
    }

    fun reset() {
        if (busy) return
        _uiState.value = UiState.Idle
        _platformResults.value = emptyMap()
        _uploadState.value = UploadState.Idle
        lastInput = null
    }

    /** 上传完成后重新查询（拉取各平台新生成的报告） */
    fun rerunQuery() {
        if (busy) return
        val input = lastInput ?: return
        startQuery(input)
    }

    /** 主动上传样本至所选平台（仅已配置 Key 的平台会被执行） */
    fun submitUpload(selected: Set<PlatformId>) {
        if (busy || uploading) return
        val input = lastInput ?: return
        val uriStr = input.localFileUri ?: run {
            _uploadState.value = UploadState.Failed("哈希查询没有本地文件，无法上传")
            return
        }
        val targets = selected.filter { keyStore.get(it) != null }
        if (targets.isEmpty()) {
            _uploadState.value = UploadState.Failed("所选平台均未配置 API Key")
            return
        }
        viewModelScope.launch {
            _uploadState.value = UploadState.Uploading(targets.size, 0)
            // 读取文件（受全局硬上限约束，各平台单独上限由 QueryEngine 判断）
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    getApplication<Application>().contentResolver
                        .openInputStream(Uri.parse(uriStr))?.use { it.readBytes() }
                }.getOrNull()
            }
            if (bytes == null || bytes.isEmpty()) {
                _uploadState.value = UploadState.Failed("文件读取失败（可能已不可访问），请重新选择文件查询")
                return@launch
            }
            if (bytes.size > QueryEngine.MAX_UPLOAD_BYTES) {
                val sizeMb = String.format(java.util.Locale.ROOT, "%.1f", bytes.size / 1024.0 / 1024.0)
                _uploadState.value = UploadState.Failed("文件 ${sizeMb}MB 超出可上传上限（100MB）")
                return@launch
            }
            val results = ConcurrentHashMap<PlatformId, UploadResult>()
            coroutineScope {
                targets.forEach { pid ->
                    launch(Dispatchers.IO) {
                        val key = runCatching { keyStore.get(pid) }.getOrNull()
                        val r = QueryEngine.uploadSample(
                            pid, key,
                            input.localFileName ?: "sample",
                            bytes, input.hashes
                        )
                        results[pid] = r
                        _uploadState.update { st ->
                            if (st is UploadState.Uploading) st.copy(done = results.size) else st
                        }
                    }
                }
            }
            _uploadState.value = UploadState.Done(results.toMap())
        }
    }

    private fun startQuery(input: QueryInput) {
        viewModelScope.launch {
            // 刷新「已配置 Key 的平台」集合：上传卡片依据它筛可上传平台
            // （免 Key 通道的 VT 没有 Key，不能出现在上传候选里）
            _configuredKeyIds.value = withContext(Dispatchers.IO) {
                PlatformId.entries.filterTo(mutableSetOf()) { pid ->
                    runCatching { keyStore.get(pid) != null }.getOrDefault(false)
                }
            }
            _uiState.value = UiState.Querying(input)
            _platformResults.value = emptyMap()
            _uploadState.value = UploadState.Idle
            lastInput = input
            val freeKeyMode = appPrefs.freeKeyMode
            coroutineScope {
                PlatformId.entries.forEach { pid ->
                    launch(Dispatchers.IO) {
                        val key = runCatching { keyStore.get(pid) }.getOrNull()
                        val result = runCatching {
                            QueryEngine.queryPlatform(pid, key, input, freeKeyMode)
                        }.getOrElse {
                            PlatformResult(
                                platform = pid,
                                status = com.virusreport.app.data.QueryStatus.ERROR,
                                verdict = com.virusreport.app.data.Verdict.UNKNOWN,
                                detail = it.message ?: "请求异常"
                            )
                        }
                        _platformResults.update { it + (pid to result) }
                    }
                }
            }
            val final = _platformResults.value
            _uiState.value = UiState.Done(QueryEngine.aggregate(input, final))
        }
    }
}

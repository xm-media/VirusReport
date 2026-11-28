package com.virusreport.app.ui.settings

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.Platforms
import com.virusreport.app.ui.theme.AccentPurple
import com.virusreport.app.ui.theme.BorderLight
import com.virusreport.app.ui.theme.TextPrimary
import com.virusreport.app.ui.theme.TextSecondary
import com.virusreport.app.ui.theme.ThreatGreen
import com.virusreport.app.util.copyToClipboard
import com.virusreport.app.util.openInCustomTab
import kotlinx.coroutines.flow.collectLatest

@Composable
fun SettingsScreen(
    onBack: () -> Unit,
    vm: SettingsViewModel = viewModel()
) {
    val ui by vm.uiState.collectAsState()
    val context = LocalContext.current
    val inputs = remember { mutableStateMapOf<PlatformId, String>() }
    val visibility = remember { mutableStateMapOf<PlatformId, Boolean>() }
    var showClearDialog by remember { mutableStateOf(false) }

    // SAF 导出：创建 JSON 文档
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { vm.exportBackup(it) } }

    // SAF 导入：打开 JSON 文档
    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { vm.importBackup(it) } }

    LaunchedEffect(Unit) {
        vm.events.collectLatest { msg ->
            Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        // 顶部栏（含 Beta 版本标记）
        Surface(color = MaterialTheme.colorScheme.background) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回", tint = TextPrimary)
                }
                Column(modifier = Modifier.padding(start = 4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "API Key 管理",
                            fontWeight = FontWeight.Bold,
                            fontSize = 18.sp,
                            color = TextPrimary
                        )
                        Spacer(Modifier.width(8.dp))
                        PillBadge(text = "Beta", fg = Color.White, bg = AccentPurple)
                    }
                    Text(
                        "已配置 ${ui.configured.size} / ${Platforms.all.size} 个平台 · v${Platforms.APP_VERSION}",
                        fontSize = 11.sp,
                        color = TextSecondary
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(
                start = 16.dp, end = 16.dp, top = 4.dp, bottom = 24.dp
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // ---------- 免 Key 查询（Beta） ----------
            item {
                FreeKeyModeCard(
                    enabled = ui.freeKeyMode,
                    onToggle = { vm.setFreeKeyMode(it) }
                )
            }

            // ---------- 平台卡片 ----------
            items(Platforms.all.size) { idx ->
                val meta = Platforms.all[idx]
                ApiKeyCard(
                    meta = meta,
                    configured = meta.id in ui.configured,
                    validating = meta.id in ui.validating,
                    inputValue = inputs[meta.id] ?: "",
                    onInputChange = { inputs[meta.id] = it },
                    visible = visibility[meta.id] ?: false,
                    onToggleVisible = { visibility[meta.id] = !(visibility[meta.id] ?: false) },
                    onSave = { vm.validateAndSave(meta.id, inputs[meta.id] ?: "") },
                    onClear = { vm.removeKey(meta.id) }
                )
            }

            // ---------- 备份 / 还原 ----------
            item {
                BackupRestoreCard(
                    configuredCount = ui.configured.size,
                    exporting = ui.exporting,
                    onExport = {
                        runCatching {
                            exportLauncher.launch("virusreport-backup.json")
                        }
                    },
                    onImport = {
                        runCatching {
                            importLauncher.launch(arrayOf("application/json"))
                        }
                    }
                )
            }

            // ---------- 仓库链接 ----------
            item {
                RepoLinkCard()
            }

            // ---------- 清除全部 ----------
            item {
                ClearAllCard(
                    enabled = ui.configured.isNotEmpty(),
                    onClick = { showClearDialog = true }
                )
            }
            item { Spacer(Modifier.height(12.dp)) }
        }
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            title = { Text("清除全部密钥？", fontWeight = FontWeight.Bold) },
            text = { Text("将删除所有 7 个平台的 API Key，此操作不可恢复。建议先导出备份。") },
            confirmButton = {
                TextButton(onClick = {
                    vm.clearAll()
                    inputs.clear()
                    showClearDialog = false
                }) { Text("清除", color = Color(0xFFE23B3B), fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) { Text("取消") }
            }
        )
    }
}

/** Beta 小徽章 */
@Composable
private fun PillBadge(text: String, fg: Color, bg: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .padding(horizontal = 7.dp, vertical = 2.dp)
    ) {
        Text(text, color = fg, fontSize = 10.sp, fontWeight = FontWeight.Bold)
    }
}

/* ------------------------------------------------------------------ */
/* 免 Key 查询模式卡片（Beta）                                          */
/* ------------------------------------------------------------------ */

@Composable
private fun FreeKeyModeCard(enabled: Boolean, onToggle: (Boolean) -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Color.White)
            .padding(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(CircleShape)
                    .background(AccentPurple.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Text("⚡", fontSize = 16.sp)
            }
            Spacer(Modifier.size(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("免 API Key 查询", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
                    Spacer(Modifier.width(6.dp))
                    PillBadge(text = "Beta", fg = Color.White, bg = AccentPurple)
                }
                Text(
                    "未配置 Key 时也可查询 VirusTotal 公开报告",
                    fontSize = 11.sp, color = TextSecondary
                )
            }
            Switch(
                checked = enabled,
                onCheckedChange = onToggle,
                colors = SwitchDefaults.colors(
                    checkedTrackColor = AccentPurple,
                    uncheckedTrackColor = Color(0xFFDCE3EC)
                )
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(
            "开启后：未配置 API Key 的 VirusTotal 将走网页公开通道查询完整报告（检出率、多引擎明细）；" +
                    "其余 6 个平台仍需配置各自的 Key。该通道为非官方接口，可能限速或变动，稳定性不做保证。",
            fontSize = 11.sp,
            color = TextSecondary,
            lineHeight = 16.sp
        )
    }
}

/* ------------------------------------------------------------------ */
/* 备份 / 还原卡片                                                      */
/* ------------------------------------------------------------------ */

@Composable
private fun BackupRestoreCard(
    configuredCount: Int,
    exporting: Boolean,
    onExport: () -> Unit,
    onImport: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Color.White)
            .padding(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(CircleShape)
                    .background(Color(0xFF1F9D55).copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Filled.Save,
                    contentDescription = null,
                    tint = Color(0xFF1F9D55),
                    modifier = Modifier.size(17.dp)
                )
            }
            Spacer(Modifier.size(10.dp))
            Column {
                Text("备份与还原", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
                Text(
                    "将已配置的 API Key 导出为 JSON，或从备份还原",
                    fontSize = 11.sp, color = TextSecondary
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        Text(
            "已配置 $configuredCount 个 Key · 备份为 JSON 明文文件，请妥善保管，避免泄露",
            fontSize = 11.sp, color = TextSecondary
        )
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (configuredCount > 0 && !exporting) Color(0xFF1F9D55) else Color(0xFF1F9D55).copy(alpha = 0.45f))
                    .clickable(enabled = configuredCount > 0 && !exporting) { onExport() }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                if (exporting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(15.dp),
                        strokeWidth = 1.8.dp,
                        color = Color.White
                    )
                } else {
                    Icon(
                        Icons.Filled.Save,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(15.dp)
                    )
                }
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color.Transparent)
                    .border(1.dp, Color(0xFF1F9D55), RoundedCornerShape(12.dp))
                    .clickable { onImport() }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Filled.Restore,
                    contentDescription = null,
                    tint = Color(0xFF1F9D55),
                    modifier = Modifier.size(15.dp)
                )
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* 仓库链接卡片                                                         */
/* ------------------------------------------------------------------ */

@Composable
private fun RepoLinkCard() {
    val context = LocalContext.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Color.White)
            .clickable {
                openInCustomTab(context, Platforms.REPO_URL)
            }
            .padding(14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(34.dp)
                .clip(CircleShape)
                .background(Color(0xFF1E2A3A).copy(alpha = 0.08f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                Icons.Filled.Code,
                contentDescription = null,
                tint = Color(0xFF1E2A3A),
                modifier = Modifier.size(17.dp)
            )
        }
        Spacer(Modifier.size(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text("GitHub 仓库", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
            Text(
                Platforms.REPO_URL.removePrefix("https://"),
                fontSize = 11.sp,
                color = TextSecondary
            )
        }
        Icon(
            Icons.Filled.OpenInNew,
            contentDescription = "打开仓库",
            tint = TextSecondary,
            modifier = Modifier.size(15.dp)
        )
    }
}

/* ------------------------------------------------------------------ */
/* 平台 API Key 卡片                                                    */
/* ------------------------------------------------------------------ */

@Composable
private fun ApiKeyCard(
    meta: com.virusreport.app.data.PlatformMeta,
    configured: Boolean,
    validating: Boolean,
    inputValue: String,
    onInputChange: (String) -> Unit,
    visible: Boolean,
    onToggleVisible: () -> Unit,
    onSave: () -> Unit,
    onClear: () -> Unit
) {
    val context = LocalContext.current
    val brand = Color(meta.colorHex)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Color.White)
            .padding(14.dp)
    ) {
        // 头部：首字母图标 + 名称 + 状态标记
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(brand.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    meta.initial,
                    color = brand,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp
                )
            }
            Spacer(Modifier.size(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(meta.displayName, fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
                Text(
                    meta.keyUrl.removePrefix("https://").substringBefore('/'),
                    fontSize = 11.sp,
                    color = TextSecondary
                )
            }
            // 状态标记：已配置（绿勾）/ 未配置（灰空心圆）
            if (configured) {
                Icon(
                    Icons.Filled.Check,
                    contentDescription = "已配置",
                    tint = ThreatGreen,
                    modifier = Modifier.size(20.dp)
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(16.dp)
                        .clip(CircleShape)
                        .background(Color.Transparent)
                        .border(1.5.dp, BorderLight, CircleShape)
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // API Key 输入框（密码模式 + 可见性切换）
        OutlinedTextField(
            value = inputValue,
            onValueChange = onInputChange,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !validating,
            placeholder = { Text("输入 API Key", fontSize = 13.sp, color = TextSecondary) },
            textStyle = TextStyle(fontSize = 13.sp),
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = onToggleVisible) {
                    Icon(
                        imageVector = if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (visible) "隐藏" else "显示",
                        tint = TextSecondary
                    )
                }
            },
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = brand,
                unfocusedBorderColor = BorderLight
            )
        )

        Spacer(Modifier.height(10.dp))

        // 操作按钮行
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(
                onClick = { openInCustomTab(context, meta.keyUrl) },
                enabled = !validating
            ) {
                Icon(
                    Icons.Filled.OpenInNew,
                    contentDescription = null,
                    modifier = Modifier.size(14.dp),
                    tint = brand
                )
                Spacer(Modifier.size(4.dp))
                Text("获取APIKey", color = brand, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            }
            Spacer(Modifier.weight(1f))
            if (configured) {
                TextButton(onClick = onClear, enabled = !validating) {
                    Text("清除", color = TextSecondary, fontSize = 12.sp)
                }
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(if (inputValue.isNotBlank()) brand else brand.copy(alpha = 0.4f))
                    .clickable(enabled = inputValue.isNotBlank() && !validating) { onSave() }
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                if (validating) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 1.6.dp,
                        color = Color.White
                    )
                } else {
                    Text(
                        if (configured) "校验并更新" else "校验并保存",
                        color = Color.White,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
private fun ClearAllCard(enabled: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Color.White)
            .clickable(enabled = enabled) { onClick() }
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center
    ) {
        Icon(
            Icons.Filled.DeleteSweep,
            contentDescription = null,
            tint = if (enabled) Color(0xFFE23B3B) else TextSecondary.copy(alpha = 0.5f),
            modifier = Modifier.size(18.dp)
        )
        Spacer(Modifier.size(8.dp))
        Text(
            "清除全部密钥",
            color = if (enabled) Color(0xFFE23B3B) else TextSecondary.copy(alpha = 0.5f),
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp
        )
    }
}

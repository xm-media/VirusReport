package com.virusreport.app.ui.home

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.virusreport.app.data.AggregatedReport
import com.virusreport.app.data.Fmt
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.Platforms
import com.virusreport.app.data.QueryStatus
import com.virusreport.app.data.RowCategory
import com.virusreport.app.data.UploadResult
import com.virusreport.app.data.UploadStatus
import com.virusreport.app.data.Verdict
import com.virusreport.app.ui.theme.AccentPurple
import com.virusreport.app.ui.theme.BgGray
import com.virusreport.app.ui.theme.BorderLight
import com.virusreport.app.ui.theme.TextPrimary
import com.virusreport.app.ui.theme.TextSecondary
import com.virusreport.app.ui.theme.ThreatAmber
import com.virusreport.app.ui.theme.ThreatAmberBg
import com.virusreport.app.ui.theme.ThreatGreen
import com.virusreport.app.ui.theme.ThreatGreenBg
import com.virusreport.app.ui.theme.ThreatGray
import com.virusreport.app.ui.theme.ThreatGrayBg
import com.virusreport.app.ui.theme.ThreatRed
import com.virusreport.app.ui.theme.ThreatRedBg
import com.virusreport.app.util.copyToClipboard

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(onOpenSettings: () -> Unit) {
    val vm: HomeViewModel = viewModel()
    val state by vm.uiState.collectAsState()
    val platformResults by vm.platformResults.collectAsState()
    val uploadState by vm.uploadState.collectAsState()
    val configuredKeys by vm.configuredKeyIds.collectAsState()
    val context = LocalContext.current

    // 选择文件：带 persistable 权限，令「上传样本」阶段可再次读取该文件
    val filePicker = rememberLauncherForActivityResult(
        OpenDocumentPersistable()
    ) { uri -> uri?.let { vm.submitFile(it) } }

    var hashInput by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize()) {
        // ---------- 顶部栏 ----------
        Surface(color = BgGray) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(AccentPurple),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Shield,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(19.dp)
                    )
                }
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "病毒样本分析",
                        fontWeight = FontWeight.Bold,
                        fontSize = 17.sp,
                        color = TextPrimary
                    )
                    Text("多源威胁情报聚合查询", fontSize = 11.sp, color = TextSecondary)
                }
                IconButton(onClick = onOpenSettings) {
                    Icon(
                        imageVector = Icons.Filled.Settings,
                        contentDescription = "API Key 设置",
                        tint = TextPrimary,
                        modifier = Modifier.size(21.dp)
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(
                start = 14.dp, end = 14.dp, bottom = 24.dp
            ),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // ---------- 查询栏 ----------
            item {
                QueryCard(
                    hashInput = hashInput,
                    onHashChange = { hashInput = it },
                    onQuery = { vm.submitHash(hashInput) },
                    onPickFile = {
                        runCatching { filePicker.launch(arrayOf("*/*")) }
                    },
                    busy = vm.busy,
                    hint = when (val s = state) {
                        is HomeViewModel.UiState.Failed -> s.message
                        else -> "支持粘贴 MD5 / SHA1 / SHA256，或选择本地文件自动计算哈希后查询"
                    },
                    hintError = state is HomeViewModel.UiState.Failed
                )
            }

            when (val s = state) {
                is HomeViewModel.UiState.Idle -> {
                    item { IdleGuideCard() }
                }

                is HomeViewModel.UiState.Hashing -> {
                    item {
                        ProgressCard(
                            title = "正在计算文件哈希",
                            subtitle = s.fileName?.let { "文件：$it" } ?: "MD5 · SHA1 · SHA256"
                        )
                    }
                }

                is HomeViewModel.UiState.Querying -> {
                    item {
                        ProgressCard(
                            title = "正在并行查询 7 个平台",
                            subtitle = "已返回 ${platformResults.size} / ${PlatformId.entries.size} 个平台"
                        )
                    }
                    item {
                        SectionCard(title = "多源情报", subtitle = "各平台实时结论") {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                PlatformId.entries.forEach { pid ->
                                    val result = platformResults[pid]
                                    PlatformChip(
                                        result ?: com.virusreport.app.data.PlatformResult(
                                            platform = pid,
                                            status = QueryStatus.LOADING,
                                            verdict = Verdict.UNKNOWN
                                        )
                                    )
                                }
                            }
                        }
                    }
                }

                is HomeViewModel.UiState.Done -> {
                    item { SummaryCard(report = s.report) }
                    item {
                        SectionCard(
                            title = "多源情报",
                            subtitle = "${s.report.platformResults.values.count { it.hasData }} 个平台返回数据 · " +
                                    "${s.report.platformResults.values.count { it.status == QueryStatus.NOT_CONFIGURED }} 个未配置"
                        ) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                PlatformId.entries.forEach { pid ->
                                    s.report.platformResults[pid]?.let { PlatformChip(it) }
                                }
                            }
                        }
                    }
                    // 查不到报告（文件查询）时：主动上传样本分析
                    item {
                        val noDataCount = s.report.platformResults.values.count {
                            it.status == QueryStatus.NOT_FOUND || it.status == QueryStatus.ERROR
                        }
                        if (s.report.input.localFileUri != null && noDataCount > 0) {
                            UploadAnalysisCard(
                                report = s.report,
                                configuredKeys = configuredKeys,
                                uploadState = uploadState,
                                onUpload = { vm.submitUpload(it) },
                                onRerun = { vm.rerunQuery() },
                                busy = vm.busy
                            )
                        }
                    }
                    item { DetectionTableCard(report = s.report) }
                }

                is HomeViewModel.UiState.Failed -> Unit
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* 查询输入卡片                                                          */
/* ------------------------------------------------------------------ */

@Composable
private fun QueryCard(
    hashInput: String,
    onHashChange: (String) -> Unit,
    onQuery: () -> Unit,
    onPickFile: () -> Unit,
    busy: Boolean,
    hint: String,
    hintError: Boolean
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color.White)
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Outlined.Search,
                contentDescription = null,
                tint = AccentPurple,
                modifier = Modifier.size(17.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text("报告查询", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
        }
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = hashInput,
            onValueChange = { v -> onHashChange(v.take(120)) },
            modifier = Modifier.fillMaxWidth(),
            placeholder = {
                Text("输入 MD5 / SHA1 / SHA256 哈希值", fontSize = 13.sp, color = TextSecondary)
            },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = AccentPurple,
                unfocusedBorderColor = BorderLight,
                focusedContainerColor = Color.White,
                unfocusedContainerColor = Color.White
            )
        )
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(
                onClick = onPickFile,
                enabled = !busy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = Icons.Outlined.FolderOpen,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(6.dp))
                Text("上传文件", fontSize = 13.sp)
            }
            Button(
                onClick = onQuery,
                enabled = !busy && hashInput.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AccentPurple),
                modifier = Modifier.weight(1f)
            ) {
                Text("查 询", fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = hint,
            fontSize = 11.sp,
            color = if (hintError) ThreatRed else TextSecondary,
            lineHeight = 15.sp
        )
    }
}

/* ------------------------------------------------------------------ */
/* 空态 / 进度卡片                                                       */
/* ------------------------------------------------------------------ */

@Composable
private fun IdleGuideCard() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color.White)
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Outlined.Info,
                contentDescription = null,
                tint = AccentPurple,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text("使用说明", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = TextPrimary)
        }
        Spacer(Modifier.height(8.dp))
        GuideLine("1", "上传本地文件，自动计算 MD5 / SHA1 / SHA256；或直接粘贴哈希值查询")
        GuideLine("2", "并行请求 VirusTotal、MalwareBazaar、HybridAnalysis、JoeSandbox、ANY.RUN、微步在线、360沙箱云 7 个平台")
        GuideLine("3", "按平台结论（恶意 / 可疑 / 未知 / 安全）彩色标签汇总展示，附多引擎检测明细")
        GuideLine("4", "首次使用请在右上角「设置」中配置各平台 API Key；或开启「免 API Key 查询（Beta）」体验 VirusTotal 公开报告")
    }
}

@Composable
private fun GuideLine(index: String, text: String) {
    Row(modifier = Modifier.padding(vertical = 3.dp)) {
        Box(
            modifier = Modifier
                .size(16.dp)
                .clip(CircleShape)
                .background(AccentPurple.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Text(index, fontSize = 10.sp, color = AccentPurple, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.width(8.dp))
        Text(text, fontSize = 12.sp, color = TextSecondary, lineHeight = 17.sp)
    }
}

@Composable
private fun ProgressCard(title: String, subtitle: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color.White)
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        CircularProgressIndicator(strokeWidth = 2.5.dp, color = AccentPurple, modifier = Modifier.size(34.dp))
        Spacer(Modifier.height(10.dp))
        Text(title, fontSize = 14.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
        Spacer(Modifier.height(3.dp))
        Text(subtitle, fontSize = 11.5.sp, color = TextSecondary)
    }
}

/* ------------------------------------------------------------------ */
/* 顶部汇总卡片                                                          */
/* ------------------------------------------------------------------ */

@Composable
private fun SummaryCard(report: AggregatedReport) {
    val vs = report.overallVerdict.style()
    val tint = vs.fg

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(
                Brush.verticalGradient(
                    colors = listOf(tint.copy(alpha = 0.14f), Color.White, Color.White),
                    startY = 0f,
                    endY = 620f
                )
            )
            .padding(18.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            DonutChart(
                detected = report.ringDetected,
                total = report.ringTotal,
                ringColor = tint,
                modifier = Modifier.size(112.dp)
            )
            Spacer(Modifier.width(16.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PillLabel(text = vs.label, fg = vs.fg, bg = vs.bg)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = report.threatName ?: "未检出已知威胁名称",
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp,
                        color = TextPrimary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = report.fileName ?: "未知文件名",
                    fontWeight = FontWeight.Bold,
                    fontSize = 21.sp,
                    color = TextPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(6.dp))
                val metaParts = buildList {
                    report.fileType?.let { add(it) }
                    Fmt.formatSize(report.fileSize)?.let { add(it) }
                    Fmt.formatTime(report.firstSeenMs)?.let { add("首见 $it") }
                }
                if (metaParts.isNotEmpty()) {
                    Text(
                        text = metaParts.joinToString(" · "),
                        fontSize = 11.5.sp,
                        color = TextSecondary,
                        lineHeight = 16.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        HorizontalDivider(color = BorderLight)
        Spacer(Modifier.height(10.dp))

        // 哈希区
        report.sha256?.let { CopyableHashRow("SHA256", it) }
        report.sha1?.let { CopyableHashRow("SHA1", it) }
        report.md5?.let { CopyableHashRow("MD5", it) }

        Spacer(Modifier.height(10.dp))
        HorizontalDivider(color = BorderLight)
        Spacer(Modifier.height(10.dp))

        // 统计行
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceEvenly
        ) {
            StatBlock("恶意", report.maliciousCount, ThreatRed)
            StatBlock("可疑", report.suspiciousCount, ThreatAmber)
            StatBlock("未检出", report.undetectedCount, ThreatGray)
            StatBlock("无害", report.harmlessCount, ThreatGreen)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = "环形图数据源：${report.ringSourceLabel}",
            fontSize = 10.sp,
            color = TextSecondary.copy(alpha = 0.8f),
            modifier = Modifier.padding(top = 4.dp)
        )
    }
}

@Composable
private fun StatBlock(label: String, value: Int, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value.toString(),
            fontSize = 19.sp,
            fontWeight = FontWeight.Bold,
            color = color
        )
        Text(text = label, fontSize = 11.sp, color = TextSecondary)
    }
}

/* ------------------------------------------------------------------ */
/* 通用分区卡片                                                          */
/* ------------------------------------------------------------------ */

@Composable
fun SectionCard(title: String, subtitle: String? = null, content: @Composable () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color.White)
            .padding(16.dp)
    ) {
        Text(title, fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
        subtitle?.let {
            Spacer(Modifier.height(3.dp))
            Text(it, fontSize = 11.sp, color = TextSecondary)
        }
        Spacer(Modifier.height(12.dp))
        content()
    }
}

/* ------------------------------------------------------------------ */
/* 检测明细表格                                                          */
/* ------------------------------------------------------------------ */

@Composable
private fun DetectionTableCard(report: AggregatedReport) {
    val detectedCount = report.rows.count {
        it.category == RowCategory.MALICIOUS || it.category == RowCategory.SUSPICIOUS
    }
    var onlyDetected by remember(report) { mutableStateOf(true) }
    val rows = remember(report, onlyDetected) {
        if (onlyDetected) {
            report.rows.filter { it.category == RowCategory.MALICIOUS || it.category == RowCategory.SUSPICIOUS }
        } else {
            report.rows
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color.White)
            .padding(16.dp)
    ) {
        Text("检测明细", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
        Spacer(Modifier.height(3.dp))
        Text(
            "引擎名 · 结论 · 检测结果（按结论排序）",
            fontSize = 11.sp,
            color = TextSecondary
        )
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterPillButton(
                text = "仅报毒 $detectedCount",
                selected = onlyDetected,
                onClick = { onlyDetected = true }
            )
            FilterPillButton(
                text = "全部 ${report.rows.size}",
                selected = !onlyDetected,
                onClick = { onlyDetected = false }
            )
        }
        Spacer(Modifier.height(10.dp))
        TableHeaderRow()
        if (rows.isEmpty()) {
            Spacer(Modifier.height(18.dp))
            Text(
                text = if (onlyDetected) "无引擎报毒记录" else "无检测数据",
                fontSize = 12.sp,
                color = TextSecondary,
                modifier = Modifier.fillMaxWidth(),
                textAlign = androidx.compose.ui.text.style.TextAlign.Center
            )
            Spacer(Modifier.height(14.dp))
        } else {
            rows.forEachIndexed { index, row ->
                DetectionRowItem(row)
                if (index < rows.lastIndex) {
                    HorizontalDivider(
                        color = BorderLight.copy(alpha = 0.7f),
                        modifier = Modifier.padding(horizontal = 4.dp)
                    )
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* 主动上传样本分析卡片（文件查询且有平台未收录时出现）                    */
/* ------------------------------------------------------------------ */

@Composable
private fun UploadAnalysisCard(
    report: AggregatedReport,
    configuredKeys: Set<PlatformId>,
    uploadState: HomeViewModel.UploadState,
    onUpload: (Set<PlatformId>) -> Unit,
    onRerun: () -> Unit,
    busy: Boolean
) {
    val noDataCount = report.platformResults.values.count {
        it.status == QueryStatus.NOT_FOUND || it.status == QueryStatus.ERROR
    }

    // 候选 = 已配置 API Key 的平台（有 Key 才能上传；免Key通道的 VT 无 Key，不在候选内）
    val candidates = PlatformId.entries.filter { it in configuredKeys }
    // 默认勾选：本次未收录或查询失败的平台；已返回数据的平台默认不选（可手动勾选追加分析）
    val selected = remember(report, configuredKeys) {
        mutableStateMapOf<PlatformId, Boolean>().apply {
            candidates.forEach { pid ->
                val st = report.platformResults[pid]?.status
                this[pid] = st == QueryStatus.NOT_FOUND || st == QueryStatus.ERROR
            }
        }
    }
    val tooLarge = (report.input.localFileSize ?: 0L) > 32L * 1024 * 1024

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(
                Brush.verticalGradient(
                    colors = listOf(AccentPurple.copy(alpha = 0.10f), Color.White)
                )
            )
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(CircleShape)
                    .background(AccentPurple.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Outlined.CloudUpload,
                    contentDescription = null,
                    tint = AccentPurple,
                    modifier = Modifier.size(16.dp)
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                "主动上传样本分析",
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
                color = TextPrimary
            )
            Spacer(Modifier.width(8.dp))
            PillLabel(text = "$noDataCount 个平台无数据", fg = ThreatAmber, bg = ThreatAmberBg)
        }
        Spacer(Modifier.height(6.dp))
        Text(
            "将该文件提交至所选平台进行引擎 / 沙箱分析，数分钟后可重新查询获取报告。" +
                    "上传将消耗平台配额（VT 免费版 20 次/天，≤32MB）。",
            fontSize = 11.sp,
            color = TextSecondary,
            lineHeight = 16.sp
        )

        when (uploadState) {
            is HomeViewModel.UploadState.Idle -> {
                if (candidates.isEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "暂无可上传的平台：$noDataCount 个平台无数据，但尚未配置任何 API Key（免Key通道不支持上传），请先到设置页配置。",
                        fontSize = 11.sp,
                        color = TextSecondary,
                        lineHeight = 16.sp
                    )
                } else if (tooLarge) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "文件超过 32MB，超出可上传上限。",
                        fontSize = 11.sp,
                        color = ThreatRed
                    )
                } else {
                    Spacer(Modifier.height(10.dp))
                    candidates.forEach { pid ->
                        val meta = Platforms.meta(pid)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color.White)
                                .border(0.75.dp, BorderLight, RoundedCornerShape(10.dp))
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(22.dp)
                                    .clip(CircleShape)
                                    .background(Color(meta.colorHex)),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    meta.initial,
                                    color = Color.White,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Text(
                                meta.displayName,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold,
                                color = TextPrimary,
                                modifier = Modifier.weight(1f)
                            )
                            Checkbox(
                                checked = selected[pid] ?: false,
                                onCheckedChange = { selected[pid] = it }
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                    }
                    val selectedIds = candidates.filter { selected[it] == true }.toSet()
                    Button(
                        onClick = { onUpload(selectedIds) },
                        enabled = selectedIds.isNotEmpty() && !busy,
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AccentPurple),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            Icons.Outlined.CloudUpload,
                            contentDescription = null,
                            modifier = Modifier.size(15.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            "上传样本至 ${selectedIds.size} 个平台",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            is HomeViewModel.UploadState.Uploading -> {
                Spacer(Modifier.height(12.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    CircularProgressIndicator(
                        strokeWidth = 2.5.dp,
                        color = AccentPurple,
                        modifier = Modifier.size(26.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        "正在上传 ${uploadState.done} / ${uploadState.total} 个平台…",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary
                    )
                }
            }

            is HomeViewModel.UploadState.Done -> {
                Spacer(Modifier.height(10.dp))
                val okCount = uploadState.results.values.count { it.status == UploadStatus.SUBMITTED }
                Text(
                    "提交完成：$okCount / ${uploadState.results.size} 个平台受理",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (okCount > 0) ThreatGreen else ThreatRed
                )
                Spacer(Modifier.height(8.dp))
                uploadState.results.forEach { (_, r) ->
                    val meta = Platforms.meta(r.platform)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(20.dp)
                                .clip(CircleShape)
                                .background(Color(meta.colorHex)),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                meta.initial,
                                color = Color.White,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                meta.displayName,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color = TextPrimary
                            )
                            Text(
                                r.detail ?: "",
                                fontSize = 10.5.sp,
                                color = if (r.status == UploadStatus.SUBMITTED) TextSecondary else ThreatRed,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (r.status == UploadStatus.SUBMITTED) {
                            Icon(
                                Icons.Filled.Check,
                                contentDescription = "已受理",
                                tint = ThreatGreen,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = onRerun,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentPurple),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        Icons.Outlined.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text("重新查询报告", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "提示：沙箱类平台分析需数分钟，稍后重新查询可见报告",
                    fontSize = 10.5.sp,
                    color = TextSecondary,
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center
                )
            }

            is HomeViewModel.UploadState.Failed -> {
                Spacer(Modifier.height(10.dp))
                Text(
                    uploadState.message,
                    fontSize = 12.sp,
                    color = ThreatRed,
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center
                )
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* 文件选择 Contract：ACTION_OPEN_DOCUMENT + persistable 权限            */
/* 默认 OpenDocument 不带 persistable flag，takePersistableUriPermission */
/* 会失败；自定义后选过的文件在「上传样本」阶段仍可读取                   */
/* ------------------------------------------------------------------ */

private class OpenDocumentPersistable : ActivityResultContract<Array<String>, Uri?>() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            if (input.isNotEmpty()) putExtra(Intent.EXTRA_MIME_TYPES, input)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
        if (resultCode == Activity.RESULT_OK) intent?.data else null
}

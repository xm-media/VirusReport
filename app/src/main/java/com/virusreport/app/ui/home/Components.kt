package com.virusreport.app.ui.home

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.virusreport.app.data.PlatformId
import com.virusreport.app.data.Platforms
import com.virusreport.app.data.PlatformResult
import com.virusreport.app.data.QueryStatus
import com.virusreport.app.data.RowCategory
import com.virusreport.app.data.Verdict
import com.virusreport.app.ui.theme.BorderLight
import com.virusreport.app.ui.theme.MonoSmall
import com.virusreport.app.ui.theme.TableHeaderBg
import com.virusreport.app.ui.theme.TextPrimary
import com.virusreport.app.ui.theme.TextSecondary
import com.virusreport.app.ui.theme.ThreatAmber
import com.virusreport.app.ui.theme.ThreatAmberBg
import com.virusreport.app.ui.theme.ThreatGray
import com.virusreport.app.ui.theme.ThreatGrayBg
import com.virusreport.app.ui.theme.ThreatGreen
import com.virusreport.app.ui.theme.ThreatGreenBg
import com.virusreport.app.ui.theme.ThreatRed
import com.virusreport.app.ui.theme.ThreatRedBg
import com.virusreport.app.ui.theme.TrackColor
import com.virusreport.app.util.copyToClipboard
import com.virusreport.app.util.openInCustomTab

/* ------------------------------------------------------------------ */
/* 液态玻璃卡片（Liquid Glass）：半透明渐变 + 高光描边 + 柔和阴影          */
/* ------------------------------------------------------------------ */

@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    corner: Dp = 20.dp,
    elevation: Dp = 4.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(corner)
    Column(
        modifier = modifier
            .shadow(
                elevation = elevation,
                shape = shape,
                ambientColor = Color(0x145865F2),
                spotColor = Color(0x225865F2)
            )
            .clip(shape)
            .background(
                Brush.linearGradient(
                    colors = listOf(
                        Color.White.copy(alpha = 0.92f),
                        Color.White.copy(alpha = 0.72f),
                        Color.White.copy(alpha = 0.86f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        Color.White.copy(alpha = 0.95f),
                        Color.White.copy(alpha = 0.35f)
                    )
                ),
                shape = shape
            )
            .padding(16.dp),
        content = content
    )
}

/** 按压缩放动效（液态触感）：按压时轻微缩小 */
@Composable
fun Modifier.pressableScale(
    pressedScale: Float = 0.97f
): Modifier {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = tween(120),
        label = "pressScale"
    )
    return this.scale(scale).clickable(
        interactionSource = interaction,
        indication = null
    ) { }
}

/* ------------------------------------------------------------------ */
/* 判定 → 颜色 / 文案映射                                                */
/* ------------------------------------------------------------------ */

data class VerdictStyle(val label: String, val fg: Color, val bg: Color)

fun Verdict.style(): VerdictStyle = when (this) {
    Verdict.MALICIOUS -> VerdictStyle("恶意", ThreatRed, ThreatRedBg)
    Verdict.SUSPICIOUS -> VerdictStyle("可疑", ThreatAmber, ThreatAmberBg)
    Verdict.CLEAN -> VerdictStyle("安全", ThreatGreen, ThreatGreenBg)
    Verdict.UNKNOWN -> VerdictStyle("未知", ThreatGray, ThreatGrayBg)
}

fun RowCategory.style(): VerdictStyle = when (this) {
    RowCategory.MALICIOUS -> VerdictStyle("恶意", ThreatRed, ThreatRedBg)
    RowCategory.SUSPICIOUS -> VerdictStyle("可疑", ThreatAmber, ThreatAmberBg)
    RowCategory.UNDETECTED -> VerdictStyle("未检出", ThreatGray, ThreatGrayBg)
    RowCategory.HARMLESS -> VerdictStyle("无害", ThreatGreen, ThreatGreenBg)
    RowCategory.TIMEOUT -> VerdictStyle("超时", ThreatGray, ThreatGrayBg)
}

/* ------------------------------------------------------------------ */
/* 通用小元素                                                           */
/* ------------------------------------------------------------------ */

/** 彩色小胶囊标签 */
@Composable
fun PillLabel(text: String, fg: Color, bg: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            color = fg,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1
        )
    }
}

/** 可点击复制的哈希行 */
@Composable
fun CopyableHashRow(label: String, value: String) {
    val context = LocalContext.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, label, value) }
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            color = TextSecondary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.width(52.dp)
        )
        Text(
            text = value,
            color = TextPrimary.copy(alpha = 0.85f),
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            lineHeight = 15.sp,
            modifier = Modifier.weight(1f)
        )
    }
}

/* ------------------------------------------------------------------ */
/* 环形图                                                               */
/* ------------------------------------------------------------------ */

@Composable
fun DonutChart(
    detected: Int,
    total: Int,
    ringColor: Color,
    modifier: Modifier = Modifier
) {
    val progress = if (total > 0) detected.toFloat() / total else 0f
    var started by remember { mutableStateOf(false) }
    val animated by animateFloatAsState(
        targetValue = if (started) progress else 0f,
        animationSpec = tween(durationMillis = 700),
        label = "donut"
    )
    LaunchedEffect(Unit) { started = true }

    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(112.dp)) {
            val stroke = 24.dp.toPx()
            val inset = stroke / 2 + 2.dp.toPx()
            val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
            drawArc(
                color = TrackColor,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            if (animated > 0f) {
                drawArc(
                    color = ringColor,
                    startAngle = -90f,
                    sweepAngle = animated * 360f,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$detected/$total",
                fontWeight = FontWeight.Bold,
                fontSize = 19.sp,
                color = TextPrimary
            )
            Text(text = "检出率", fontSize = 11.sp, color = TextSecondary)
        }
    }
}

/* ------------------------------------------------------------------ */
/* 多源情报 Chip                                                         */
/* ------------------------------------------------------------------ */

@Composable
fun PlatformChip(result: PlatformResult) {
    val context = LocalContext.current
    val meta = Platforms.all.first { it.id == result.platform }
    val loading = result.status == QueryStatus.LOADING

    Column(
        modifier = Modifier
            .clip(RoundedCornerShape(14.dp))
            .background(Color.White)
            .border(0.75.dp, BorderLight, RoundedCornerShape(14.dp))
            .let { m ->
                if (result.reportUrl != null) {
                    m.clickable { openInCustomTab(context, result.reportUrl!!) }
                } else m
            }
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .width(150.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(24.dp)
                    .clip(CircleShape)
                    .background(Color(meta.colorHex)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = meta.initial,
                    color = Color.White,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = meta.displayName,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (result.reportUrl != null) {
                Icon(
                    imageVector = Icons.Outlined.OpenInNew,
                    contentDescription = "查看报告",
                    tint = TextSecondary,
                    modifier = Modifier.size(13.dp)
                )
            }
        }
        Spacer(Modifier.height(7.dp))
        if (loading) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(
                    strokeWidth = 1.6.dp,
                    modifier = Modifier.size(12.dp),
                    color = ThreatGray
                )
                Spacer(Modifier.width(6.dp))
                Text("查询中…", fontSize = 11.sp, color = TextSecondary)
            }
        } else {
            val (pillText, fg, bg) = chipStatus(result)
            PillLabel(text = pillText, fg = fg, bg = bg)
        }
        val note = result.note ?: result.detail
        if (!note.isNullOrBlank() && result.status != QueryStatus.ERROR) {
            Spacer(Modifier.height(5.dp))
            Text(
                text = note,
                fontSize = 10.5.sp,
                color = TextSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        } else if (result.status == QueryStatus.ERROR) {
            Spacer(Modifier.height(5.dp))
            Text(
                text = note ?: result.detail ?: "查询失败",
                fontSize = 10.5.sp,
                lineHeight = 14.sp,
                color = ThreatRed
            )
        }
    }
}

private fun chipStatus(result: PlatformResult): Triple<String, Color, Color> = when (result.status) {
    QueryStatus.NOT_CONFIGURED -> Triple("未配置", ThreatGray, ThreatGrayBg)
    QueryStatus.NOT_FOUND -> Triple("无数据", ThreatGray, ThreatGrayBg)
    QueryStatus.ERROR -> Triple("查询失败", ThreatRed, ThreatRedBg)
    QueryStatus.LOADING -> Triple("查询中", ThreatGray, ThreatGrayBg)
    QueryStatus.SUCCESS -> when (result.verdict) {
        Verdict.MALICIOUS -> Triple("恶意", ThreatRed, ThreatRedBg)
        Verdict.SUSPICIOUS -> Triple("可疑", ThreatAmber, ThreatAmberBg)
        Verdict.CLEAN -> Triple("安全", ThreatGreen, ThreatGreenBg)
        Verdict.UNKNOWN -> Triple("未知", ThreatGray, ThreatGrayBg)
    }
}

/* ------------------------------------------------------------------ */
/* 检测明细表格                                                          */
/* ------------------------------------------------------------------ */

@Composable
fun TableHeaderRow() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(TableHeaderBg)
            .padding(horizontal = 10.dp, vertical = 9.dp)
    ) {
        Text(
            "引擎名", fontSize = 11.5.sp, fontWeight = FontWeight.Bold,
            color = TextPrimary, modifier = Modifier.weight(0.30f)
        )
        Text(
            "结论", fontSize = 11.5.sp, fontWeight = FontWeight.Bold,
            color = TextPrimary, modifier = Modifier.weight(0.22f)
        )
        Text(
            "检测结果", fontSize = 11.5.sp, fontWeight = FontWeight.Bold,
            color = TextPrimary, modifier = Modifier.weight(0.48f)
        )
    }
}

@Composable
fun DetectionRowItem(row: com.virusreport.app.data.DetectionRow) {
    val s = row.category.style()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = 7.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = row.engine,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            color = TextPrimary,
            modifier = Modifier.weight(0.34f)
        )
        Text(
            text = s.label,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            color = s.fg,
            modifier = Modifier.weight(0.16f)
        )
        Text(
            text = row.result ?: "—",
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            color = if (row.result.isNullOrBlank()) TextSecondary else TextPrimary.copy(alpha = 0.9f),
            lineHeight = 15.sp,
            modifier = Modifier.weight(0.50f)
        )
    }
}

/** 筛选胶囊按钮（仅报毒 / 全部） */
@Composable
fun FilterPillButton(
    text: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .let { m ->
                if (selected) m.background(com.virusreport.app.ui.theme.AccentPurple)
                else m
                    .background(Color.White)
                    .border(0.75.dp, BorderLight, RoundedCornerShape(50))
            }
            .clickable { onClick() }
            .padding(horizontal = 14.dp, vertical = 7.dp)
    ) {
        Text(
            text = text,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            color = if (selected) Color.White else TextSecondary,
            textAlign = TextAlign.Center
        )
    }
}

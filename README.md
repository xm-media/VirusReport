# 病毒样本分析报告查询 App（VirusReport）v1.3.0-beta

一个安卓端**病毒样本多源情报查询工具**：上传文件或输入哈希，**并行查询 7 个威胁情报 / 沙箱平台**，按统一报告样式汇总展示检出率、威胁标签、多源结论与检测明细。

> 当前版本：**1.3.0-beta**（修复微步报告解析与主动上报触发；新增持久化文件权限）

## v1.3.0-beta 修复说明

- **微步在线报告解析修复**：v3 接口实际响应为 `data: { summary, multiengines }` 包裹结构，此前直接从根节点取值导致「查询成功但内容恒为空」；现按 `data.multi_engines`（"7/25"）、`multiengines.result/scans`（字符串或对象两种形态）兼容解析，未收录类 verbose_msg 归入「无数据」
- **主动上传触发修复**：上传候选改为**真实已配置 Key 的平台**（免Key通道的 VirusTotal 无 Key 不再误入候选，避免「点了上传却报未配置」）；出现条件放宽为「未收录**或查询失败**」；已配置 Key 且查询正常的平台也可手动勾选追加分析
- **文件读取权限修复**：文件选择器改为自定义 `ACTION_OPEN_DOCUMENT` + persistable flag，`takePersistableUriPermission` 生效，上传阶段可稳定读取所选文件

## 功能概览

### 主页（报告查询）
- **上传文件**：自动流式计算 MD5 / SHA1 / SHA256（无需上传文件本体，仅用哈希查询）
- **直接输入哈希**：支持 32 位 MD5 / 40 位 SHA1 / 64 位 SHA256，输入即时校验
- **并行查询 7 个平台**，按完成顺序逐个回填结果：
  - 顶部概览卡片：检出率环形图、威胁标签（恶意/可疑/安全/未知）、威胁名称、文件名、类型/大小/首见时间、SHA256/SHA1/MD5（点击复制）、检出统计
  - 中部「多源情报」：各平台结论彩色 Chip（恶意=红 / 可疑=黄 / 未知=灰 / 安全=绿，另有未配置/无数据/查询失败状态）
  - 底部「检测明细」表格：引擎名 | 结论 | 检测结果，支持「仅报毒 / 全部」筛选
- **主动上传样本分析**：文件查询且有平台未收录或查询失败时，自动出现上传卡片——默认勾选无数据平台（可手动追加），一键并行提交样本，完成后可「重新查询报告」拉取新报告

### 设置页（API Key 管理）
- **免 API Key 查询（Beta）**：顶部独立开关，开启后未配置 Key 的 VirusTotal 走网页公开通道查询完整报告（检出率 + 多引擎明细）；其余平台仍用各自的 Key
- 7 个平台各一张卡片：平台名 + 首字母圆形图标（品牌色占位 Logo）
- API Key 输入框：密码模式，带可见性切换
- 「获取APIKey」按钮：Chrome Custom Tabs 打开对应领取页
- 状态标记：已配置（绿色勾）/ 未配置（灰色空心圆）
- **保存即校验**：调用各平台轻量校验接口验证，通过才持久化（EncryptedSharedPreferences 加密存储）；失败 Toast 提示并保留输入
- **备份与还原**：一键导出全部已配置 Key 为 JSON 文件（SAF 保存）/ 从备份 JSON 还原（合并导入，不清空现有 Key）
- **GitHub 仓库链接卡片**：点击直达源码仓库
- 「清除全部密钥」按钮，带确认对话框（提示先备份）

## 支持的平台与 API Key 领取地址

| 平台 | 领取地址 | 查询接口 |
|---|---|---|
| VirusTotal | https://www.virustotal.com/gui/my-apikey | `GET /api/v3/files/{hash}` |
| MalwareBazaar | https://auth.abuse.ch/ | `POST /api/v1/` (`query=get_info`) |
| HybridAnalysis | https://www.hybrid-analysis.com/my-profile?tab=#api-key-tab | `POST /api/v2/search/hash` |
| JoeSandbox | https://jbxcloud.joesecurity.org/user/settings | `POST /api/v2/analysis/search` |
| ANY.RUN | https://app.any.run/profile | `POST /v1/intelligence/api/search`（TI Lookup） |
| 微步在线 | https://x.threatbook.cn/v5/myApi | `POST /v3/file/report` |
| 360沙箱云 | https://ata.360.net/account/info | `GET /api/v2/task/search?query={hash}` |

> 部分平台（VirusTotal、ANY.RUN、微步、360）在国内网络环境下可能需要代理访问。

### 上传接口（主动上传样本分析）

| 平台 | 上传接口 | 说明 |
|---|---|---|
| VirusTotal | `POST /api/v3/files` | 免费版 20 次/天、4 次/分，≤32MB |
| MalwareBazaar | `POST /api/v1/` (`upload_sample`) | 需 abuse.ch 授权账号 |
| HybridAnalysis | `POST /api/v2/submit/file` | ≤100MB，约 2-5 分钟出报告 |
| JoeSandbox | `POST /v2/submission/new` | 自动 accept-tac |
| ANY.RUN | `POST /v1/analysis` | 需订阅；交互式沙箱约 1-3 分钟 |
| 微步在线 | `POST /api.threatbook.cn/v3/file/upload` | ≤100MB |
| 360沙箱云 | `POST /api/v2/task/submit` | category=file + config_map |

> 应用统一限制上传文件 ≤32MB（以最严格的 VT 免费版为基准）。上传后的报告生成时间：VT 数分钟、沙箱类 1-10 分钟；在卡片点「重新查询报告」即可拉取。

## 环境要求

- Android Studio Koala（2024.1.1）或更高版本
- JDK 17+（Android Studio 内置）
- Android SDK Platform 34、Build Tools 34.0.0（IDE 会自动安装）

## 构建

```bash
# 使用 Gradle Wrapper（首次会自动下载 Gradle 8.7）
./gradlew assembleDebug
# 输出: app/build/outputs/apk/debug/app-debug.apk
```

或在 Android Studio 中直接打开工程，点击 Run。

> 国内网络可在 `gradle/wrapper/gradle-wrapper.properties` 中将发行版地址替换为镜像，例如：
> `https://mirrors.cloud.tencent.com/gradle/gradle-8.7-bin.zip`
> `settings.gradle.kts` 已配置阿里云 Maven 镜像优先。

## 技术栈

- Kotlin 2.0 + Jetpack Compose（Material 3）
- MVVM：`HomeViewModel` / `SettingsViewModel` + StateFlow
- OkHttp（协程封装）+ org.json 响应解析
- EncryptedSharedPreferences（AES-256）存储 API Key
- Chrome Custom Tabs（androidx.browser）

## 工程结构

```
app/src/main/java/com/virusreport/app/
├── App.kt                      # Application：初始化 KeyStore
├── MainActivity.kt             # 入口 + 路由（主页/设置，带转场动画）
├── data/
│   ├── Model.kt                # 领域模型（平台、结论、状态、报告、上传结果）
│   ├── ApiKeyStore.kt          # 加密 Key 存储 + 备份导出/导入
│   ├── AppPrefs.kt             # 普通偏好（免Key模式开关等）
│   ├── Http.kt                 # OkHttp 协程封装 + multipart 上传
│   ├── Fmt.kt                  # 哈希校验 / 大小 / 日期工具
│   ├── HashUtils.kt            # 文件哈希流式计算
│   ├── QueryEngine.kt          # 并行查询调度 + 结果聚合 + 上传调度
│   └── platforms/              # 7 个平台 API 客户端（查询 + Key 校验 + 上传）
└── ui/
    ├── theme/                  # 主题与配色
    ├── home/                   # 主页：查询栏、概览卡、多源 Chip、明细表、上传卡片
    └── settings/               # 设置页：免Key开关、Key 卡片、备份还原、仓库链接、清除
```

## 使用说明

1. 首次启动进入「设置」，逐个填入你拥有的平台 API Key 并保存（自动校验）；也可用「备份还原」从 JSON 导入
2. 没有 Key？开启设置页顶部「免 API Key 查询（Beta）」，VirusTotal 公开报告即可查询
3. 回到主页，选择文件或粘贴哈希，点击「查询」
4. 查看聚合报告；未配置 Key 的平台会显示灰色「未配置」Chip，配置越多信息越全
5. 点击哈希行可复制对应值；部分平台 Chip 右侧 ↗ 可跳转 Web 报告
6. 文件查询有平台无数据时，卡片会提示「主动上传样本分析」——默认勾选无数据平台提交样本，数分钟后点「重新查询报告」

## 免 Key 模式（Beta）说明

- 数据来源：VirusTotal 网页端公开 UI 接口（`/ui/files/{hash}`），与官方 API v3 数据同源
- 限制：非官方承诺接口，存在限速 / 变动 / 风控拦截的可能，稳定性不做保证；仅覆盖 VirusTotal，其余 6 个平台仍需各自 Key；免 Key 通道不支持上传样本
- 关闭开关后即恢复仅使用已配置 Key 的官方通道

## 备份格式示例

```json
{
  "app": "VirusReport",
  "version": 1,
  "exportedAt": 1732700000000,
  "keys": {
    "vt": "你的VirusTotal Key",
    "mb": "...",
    "ha": "...",
    "joe": "...",
    "anyrun": "...",
    "threatbook": "...",
    "sandbox360": "..."
  }
}
```

> 备份为明文 JSON，请妥善保管，避免泄露。

## 构建方法

- 环境要求：JDK 17+、Android SDK（compileSdk 34，即 Android 14 平台包 + Build-Tools 34）
- 依赖仓库已配置阿里云镜像（`settings.gradle.kts`），Gradle Wrapper 分发源为腾讯镜像，国内网络可快速构建
- 命令行构建：项目根目录执行 `./gradlew assembleDebug`，产物在 `app/build/outputs/apk/debug/`
- Android Studio：直接 Open 项目根目录，等待 Sync 完成后 Run
- 首次构建需联网下载依赖（仓库不含 APK 产物，请自行构建）

> **注意事项**
> - 仓库未包含二进制文件 `gradle/wrapper/gradle-wrapper.jar`：命令行构建若提示缺失，先执行一次 `gradle wrapper --gradle-version 8.7` 重新生成，或直接用 Android Studio 打开（IDE 自动处理）
> - 通过 API 提交的脚本不保留可执行位：克隆后如需 `./gradlew`，请先 `chmod +x gradlew`（或使用 `sh gradlew assembleDebug`）

## 免责声明

本工具查询阶段仅做**哈希级查询**（不上传文件本体）；「主动上传样本分析」需用户明确勾选平台并点击提交后才会上传文件。数据结论来自各平台公开 API，仅供安全研究参考。

# Sky 安装包更新

国服原生库可包含多个可执行 PT_LOAD 段。提取器按真实虚拟地址合并扫描所有执行段，间隙不读取数据段内容，跨段 BL 调用纳入构造器唯一性与 RPC 描述符闭包验证。不会因为出现额外执行段就跳过国服，也不会只扫描最大段而漏算。

下载页：`/ios/dl/`。版本与协议页：`/ios/versions/`。工作流每小时第 17、47 分钟检查一次，也可在 Actions 手动运行，选择国服、国际服或两服。每次查询官方最新下载地址，按 APK 包名和 build 分服校验。

国服从网易官方下载页解析最新版 `com.netease.sky`，国际服从华为官方版本接口获取 `com.tgc.sky.android.huawei`，HMS 同步检查。安装包使用 HTTPS Range 读取所需条目，不把整个 APK、原生库或 DEX 提交进仓库。清单、DEX BuildConfig 版本不一致会拒绝更新。没有游戏登录、玩家账号或会话数据，也不需要额外访问令牌。

## 输出

- `bese/sky/manifest.json`：本次状态和每服最近成功结果。
- `bese/sky/cn/`、`bese/sky/intl/`：`version.json`、`build-config.json`、`map-hashes.json`、`map-hashes.csv`、`netversion.json`、`ntcfgss.json`。
- `bese/com.tgc.sky.android/`：兼容已有页面的 `huawei.json`、图标、`sky.json`、`status.json` 和 `BuildConfig.txt`。

BuildConfig key 指安装包内公开编译的 `SKY_BUILD_ACCESS_KEY`，不是 GitHub、Tailscale 或玩家会话密钥。

本工作流读取普通 DEX 的公开 BuildConfig，并按实际编号逐个读取 `_ntcfgss*.dat` 的原始字节，搜索完整的 `1743442606-` 加 64 位十六进制字面字符串。支持 ASCII 与 UTF-16LE，不改变或解码容器内容。缺失、不完整或相互冲突的候选值不能作为有效 key；同一值重复出现不算冲突。`ntcfgss.json` 记录全部文件的扫描状态，来源文件、偏移和内容指纹随 key 发布。

只有明文 key 时，版本字段来自同一 APK 的 AndroidManifest，并与地图和 NetVersion 使用同一包指纹发布。未找到明文 key 时，只在包名、build、包指纹完全一致的情况下保留此前已知值；新包不沿用旧 key。

## 地图哈希

对每张 `assets/Data/Levels/<scene>/Objects.level.bin` 校验 TGCL 头及记录数，按记录类型顺序使用原生 signed-char FNV-1a32，再异或折叠到 16 位。地图长码另以精确英文名的普通 FNV-1a32 计算。每行带源文件 SHA256，输出分别绑定服务器、包名和版本。

无法完整验证的记录不输出可用短哈希。如果包内出现 PatchLevels，基础值另存 `base_short_hash`，状态为 `patch_override_unresolved`。包内结果不等于已验证的在线热更新结果，不会填入另一服或旧版本值。

## SV/CV 与 NetVersion 后五项

SV/CV：在 AArch64 原生库中定位 `ServerVersion: %hu`、`ClientVersion: %hu` 的字符串引用，再沿 LDR/LDRH 和 ELF RELA 重定位读取实际 u16 常量。使用动态定位，不写死数值或偏移。多个引用不一致、指针未解析或包内缺少证据均拒绝替换，不把源码回退表当作安装包提取结果。`protocol_evidence` 记录本次引用、常量地址及原生库 SHA256。

后五项已接入用户提供的 `extract-tail-20261226.py` 所示包内构造分析，提取实现为 `scripts/native_tail.py`，没有 `--known-tail0` 或外部已知值覆盖入口：

- 第 1 项：扫描描述符构造器与调用点，解析类型名及父描述符，建立 RPC 继承闭包；排除 `NetRpcBase`，包含 `NetRpcBase`/`NetRpcEventBase` 派生类型及 `NetRpcEventBase` 本身。对唯一类名按 strcmp 顺序拼接，以 FNV-1a32 初值 `0x811c9dc5` 累加并折叠至 u16。
- 第 2 项：唯一 NetVersion 构造器调用前的 `mov w4,#imm`，并与 `NetVersion: ` 字符串引用定位结果交叉检查。
- 第 3、4 项：构造器 `stur wzr,[x0,#6]` 对应的两个零字段。
- 第 5 项：零填充快照缓冲区后，写入快照头首 u16 的唯一常量；同时要求 NetVersion 调用点存在 `ldrh w5,[x8,#0xc]`，记录零填充调用与头字段写入地址。

任何未解析的描述符、父类/同名冲突、继承环、构造器/头常量歧义或缺少签名，都会阻止发布完整协议组，保留最近成功结果；不以源码表补齐。`package_tail5` 与 `tail5` 都来自当次库；成功时 `protocol_complete=true`，五项来源均为 `package`。证据包含 RPC 类名清单和其 SHA256、入选数量、构造器/调用点地址、快照写入地址及原生库 SHA256。

国际服 433304 本机原生库复算结果为 `[4685,23536,0,0,25504]`，2859 个描述符中入选 191 个 RPC 类型，未解析调用点为 0；`4685` 来自复算而非源码回退表中的 `39133`。此验证不等于所有版本或在线热更新均已验证，工作流每次仍重新定位并校验。

没有 Python 版本数值表或跨版本补值。国服和国际服各自解析，不混用。国际服 433304 原生库实际读出 SV=443、CV=5131，旧源码中的 442/5127 会被标记 `source_protocol_outdated`，不会覆盖包内结果。

独立页面：`/ios/versions/`。客户端一次读取 `bese/sky/<cn|intl>/client-parameters.json`，其中版本、key、地图码/哈希和协议字段属于同一版本及包指纹，避免分批更新时串用。

## 失败与发布

每服独立校验，失败保留该服上次成功数据，`manifest.json` 记录错误。两服可以独立成功。Actions 摘要列出本次 build、SV/CV、后五项及状态，并保留七天公开元数据工件。工作流部署结果后将上游失败标记为失败。Pages 用官方部署 action 发布；普通 GitHub 凭据仅在提交元数据步骤使用，浏览器不持有凭据。

本机复现：Python 3.12，安装 `requirements.txt`；Android SDK 提供 `aapt`。执行：

```
python -m unittest discover -s tests -p 'test_public_*.py' -v
python scripts/update_sky.py --aapt /path/to/aapt --region all
```

# Sky 安装包更新

下载页：`/ios/dl/`。工作流每小时第 17、47 分钟检查一次，也可在 Actions 手动运行，选择国服、国际服或两服。

国服从网易官方下载页解析最新版 `com.netease.sky`，国际服从华为官方版本接口获取 `com.tgc.sky.android.huawei`，HMS 同步检查。安装包使用 HTTPS Range 读取所需条目，不把整个 APK、原生库或 DEX 提交进仓库。清单、DEX BuildConfig 版本不一致会拒绝更新。没有游戏登录、玩家账号或会话数据，也不需要额外访问令牌。

## 输出

- `bese/sky/manifest.json`：本次状态和每服最近成功结果。
- `bese/sky/cn/`、`bese/sky/intl/`：`version.json`、`build-config.json`、`map-hashes.json`、`map-hashes.csv`、`netversion.json`、`ntcfgss.json`。
- `bese/com.tgc.sky.android/`：兼容已有页面的 `huawei.json`、图标、`sky.json`、`status.json` 和 `BuildConfig.txt`。

BuildConfig key 指安装包内公开编译的 `SKY_BUILD_ACCESS_KEY`，不是 GitHub、Tailscale 或玩家会话密钥。

国服扫描普通 DEX 和包内实际存在的全部 `_ntcfgss*.dat`，未带编号的 `_ntcfgss.dat` 视为第 1 段，随后按数字顺序读取，编号不写死，找到 key 后仍完成剩余文件校验。每份文件从 DEX 魔数推导编码基值，逐个 1 KiB 块恢复编码前缀，以原始 SHA1 和 Adler32 同时通过确定前缀长度；不是固定使用某个 XOR key 或某个文件编号。恢复的 BuildConfig 与 APK 清单版本、build 交叉验证。冲突或解码失败则保留上次成功结果。`ntcfgss.json` 记录每段来源、文件 SHA256、解码方式和命中位置，不发布恢复后的 DEX 二进制。

## 地图哈希

对每张 `assets/Data/Levels/<scene>/Objects.level.bin` 校验 TGCL 头及记录数，按记录类型顺序使用原生 signed-char FNV-1a32，再异或折叠到 16 位。地图长码另以精确英文名的普通 FNV-1a32 计算。每行带源文件 SHA256，输出分别绑定服务器、包名和版本。

无法完整验证的记录不输出可用短哈希。如果包内出现 PatchLevels，基础值另存 `base_short_hash`，状态为 `patch_override_unresolved`。包内结果不等于已验证的在线热更新结果，不会填入另一服或旧版本值。

## NetVersion 后五项

通过 AArch64 原生库的 `NetVersion: ` 字符串交叉引用定位构造器，自动提取固定字段和两个零字段，不依赖固定文件偏移。

`package_tail5` 保留安装包动态解析的结果，其中第 1、5 项来自运行时，包内扫描结果为 null。按用户要求，工作流另外读取真实源码 `source-protocol/JoinProtocolDefaults.kt` 的 SV、CV 与完整五项；仅当源码的安装包版本/build 与本次包完全一致、并且不与原生提取项冲突时补全 `tail5`。`tail5_sources` 区分包内提取和源码补全。源码说明原文保留，国际服运行时项仍未在线验证，不宣称全部由安装包提取。

没有 Python 版本数值表或跨版本补值。版本、build key、地图哈希、原生构造器字段从当次官方安装包读取并校验。新包与源码版本不匹配时协议字段保持待解析。国服和国际服各自解析，不混用。

独立页面：`/ios/versions/`。客户端一次读取 `bese/sky/<cn|intl>/client-parameters.json`，其中版本、key、地图码/哈希和协议字段属于同一版本及包指纹，避免分批更新时串用。

## 失败与发布

每服独立校验，失败保留该服上次成功数据，`manifest.json` 记录错误。两服可以独立成功。工作流部署结果后将上游失败标记为失败，便于排查。Pages 用官方部署 action 发布；普通 GitHub 凭据仅在提交元数据步骤使用，浏览器不持有凭据。

本机复现：Python 3.12，安装 `requirements.txt`；Android SDK 提供 `aapt`。执行：

```
python -m unittest discover -s tests -v
python scripts/update_sky.py --aapt /path/to/aapt --region all
```

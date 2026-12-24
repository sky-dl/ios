# Sky 安装包更新

下载页：`/ios/dl/`。版本与协议页：`/ios/versions/`。工作流每小时第 17、47 分钟检查一次，也可在 Actions 手动运行，选择国服、国际服或两服。每次查询官方最新下载地址，按 APK 包名和 build 分服校验。

国服从网易官方下载页解析最新版 `com.netease.sky`，国际服从华为官方版本接口获取 `com.tgc.sky.android.huawei`，HMS 同步检查。安装包使用 HTTPS Range 读取所需条目，不把整个 APK、原生库或 DEX 提交进仓库。清单、DEX BuildConfig 版本不一致会拒绝更新。没有游戏登录、玩家账号或会话数据，也不需要额外访问令牌。

## 输出

- `bese/sky/manifest.json`：本次状态和每服最近成功结果。
- `bese/sky/cn/`、`bese/sky/intl/`：`version.json`、`build-config.json`、`map-hashes.json`、`map-hashes.csv`、`netversion.json`、`ntcfgss.json`。
- `bese/com.tgc.sky.android/`：兼容已有页面的 `huawei.json`、图标、`sky.json`、`status.json` 和 `BuildConfig.txt`。

BuildConfig key 指安装包内公开编译的 `SKY_BUILD_ACCESS_KEY`，不是 GitHub、Tailscale 或玩家会话密钥。

本工作流读取普通 DEX 的公开 BuildConfig，不调用受保护容器的解码或密钥推导。若普通 DEX 中没有 BuildConfig，只在包名、build、包指纹完全一致时保留此前的已知值；新包不沿用旧 key，字段标记待提供。`ntcfgss.json` 仅列出容器名称并标记 `not_processed`。

## 地图哈希

对每张 `assets/Data/Levels/<scene>/Objects.level.bin` 校验 TGCL 头及记录数，按记录类型顺序使用原生 signed-char FNV-1a32，再异或折叠到 16 位。地图长码另以精确英文名的普通 FNV-1a32 计算。每行带源文件 SHA256，输出分别绑定服务器、包名和版本。

无法完整验证的记录不输出可用短哈希。如果包内出现 PatchLevels，基础值另存 `base_short_hash`，状态为 `patch_override_unresolved`。包内结果不等于已验证的在线热更新结果，不会填入另一服或旧版本值。

## SV/CV 与 NetVersion 后五项

SV/CV：在 AArch64 原生库中定位 `ServerVersion: %hu`、`ClientVersion: %hu` 的字符串引用，再沿 LDR/LDRH 和 ELF RELA 重定位读取实际 u16 常量。使用动态定位，不写死数值或偏移。多个引用不一致、指针未解析或包内缺少证据均拒绝替换，不把源码回退表当作安装包提取结果。`protocol_evidence` 记录本次引用、常量地址及原生库 SHA256。

后五项：通过 `NetVersion: ` 字符串引用定位构造器，提取固定字段和两个零字段。第 1 项为运行时 manager hash 折叠值，第 5 项为运行时协议 u16；静态分析未确定时，在 `package_tail5` 与 `tail5` 中明确为 null，来源 `runtime_required`。页面显示“待解析”，不使用旧表填满。完整运行时参考仅在精确版本匹配时另存 `reference_tail5`，不会进入可用参数。`protocol_complete=false` 表示不能单凭该静态数据构造完整五项。

没有 Python 版本数值表或跨版本补值。国服和国际服各自解析，不混用。国际服 433304 原生库实际读出 SV=443、CV=5131，旧源码中的 442/5127 会被标记 `source_protocol_outdated`，不会覆盖包内结果。

独立页面：`/ios/versions/`。客户端一次读取 `bese/sky/<cn|intl>/client-parameters.json`，其中版本、key、地图码/哈希和协议字段属于同一版本及包指纹，避免分批更新时串用。

## 失败与发布

每服独立校验，失败保留该服上次成功数据，`manifest.json` 记录错误。两服可以独立成功。Actions 摘要列出本次 build、SV/CV、后五项及状态，并保留七天公开元数据工件。工作流部署结果后将上游失败标记为失败。Pages 用官方部署 action 发布；普通 GitHub 凭据仅在提交元数据步骤使用，浏览器不持有凭据。

本机复现：Python 3.12，安装 `requirements.txt`；Android SDK 提供 `aapt`。执行：

```
python -m unittest discover -s tests -p 'test_public_*.py' -v
python scripts/update_sky.py --aapt /path/to/aapt --region all
```

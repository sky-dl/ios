# Sky 安装包更新

下载页：`/ios/dl/`。工作流每小时第 17、47 分钟检查一次，也可在 Actions 手动运行，选择国服、国际服或两服。

国服从网易官方下载页解析最新版 `com.netease.sky`，国际服从华为官方版本接口获取 `com.tgc.sky.android.huawei`，HMS 同步检查。安装包使用 HTTPS Range 读取所需条目，不把整个 APK、原生库或 DEX 提交进仓库。清单、DEX BuildConfig 版本不一致会拒绝更新。没有游戏登录、玩家账号或会话数据，也不需要额外访问令牌。

## 输出

- `bese/sky/manifest.json`：本次状态和每服最近成功结果。
- `bese/sky/cn/`、`bese/sky/intl/`：`version.json`、`build-config.json`、`map-hashes.json`、`map-hashes.csv`、`netversion.json`。
- `bese/com.tgc.sky.android/`：兼容已有页面的 `huawei.json`、图标、`sky.json`、`status.json` 和 `BuildConfig.txt`。

BuildConfig key 指安装包内公开编译的 `SKY_BUILD_ACCESS_KEY`，不是 GitHub、Tailscale 或玩家会话密钥。

网易当前包只有壳 DEX，没有可读取的 TGC BuildConfig。国服版本从清单读取，地图和原生库继续独立提取；其 `build-config.json` 明确输出 `build_config_not_exposed` 和 null key，不借用国际服 key。国际服必须成功读取并交叉验证 BuildConfig 才发布新版本。

## 地图哈希

对每张 `assets/Data/Levels/<scene>/Objects.level.bin` 校验 TGCL 头及记录数，按记录类型顺序使用原生 signed-char FNV-1a32，再异或折叠到 16 位。地图长码另以精确英文名的普通 FNV-1a32 计算。每行带源文件 SHA256，输出分别绑定服务器、包名和版本。

无法完整验证的记录不输出可用短哈希。如果包内出现 PatchLevels，基础值另存 `base_short_hash`，状态为 `patch_override_unresolved`。包内结果不等于已验证的在线热更新结果，不会填入另一服或旧版本值。

## NetVersion 后五项

通过 AArch64 原生库的 `NetVersion: ` 字符串交叉引用定位构造器，自动提取固定字段和两个零字段，不依赖固定文件偏移。

`package_tail5` 中第 1、5 项保留 null：原生构造器分别读取运行时 manager 哈希和协议字段，不能仅凭固定立即数确定。`tail5` 保留 null，避免调用方把参考值误当成可直接发送的实时值。

`config/netversion-references.json` 另存本机已有的完整五项参考值、SV/CV 和证据。只有服务器、包名、版本、build 全匹配，且包内固定项不冲突，才输出 `reference_tail5`。国际服运行时项仍未验证；参考值不会自动迁移到新版本。新版本可先发布确定字段，明确显示缺失状态。

## 失败与发布

每服独立校验，失败保留该服上次成功数据，`manifest.json` 记录错误。两服可以独立成功。工作流部署结果后将上游失败标记为失败，便于排查。Pages 用官方部署 action 发布；普通 GitHub 凭据仅在提交元数据步骤使用，浏览器不持有凭据。

本机复现：Python 3.12，安装 `requirements.txt`；Android SDK 提供 `aapt`。执行：

```
python -m unittest discover -s tests -v
python scripts/update_sky.py --aapt /path/to/aapt --region all
```

# vague

基于 Rust 和 gpui-kit 构建的 Mihomo/Clash 桌面客户端，提供配置管理、代理与策略组、规则、连接追踪、日志、系统代理、TUN、DNS 分流与防污染、自定义 Fake-IP 地址池与出站 IP 优先级、GeoData 托管更新与热重载及自动代理探测等功能。

## 构建与运行

需要安装 Rust stable 工具链（`>= 1.100.1`），并准备兼容的核心可执行文件（要求 Mihomo/Clash 核心版本 `>= v1.19.34`，以支持 Shadowsocks 2022 多用户监听；当前路由架构不支持 `proxy-providers`）。在项目根目录执行：

```bash
cargo run
```

构建发布版本：

```bash
cargo build --workspace --release --bins
```

该命令会在 `target/release/` 下生成主程序 `vague`、独立无头网络模块 `vague-core`、独立提权辅助程序 `vague-helper` 和独立配置迁移工具 `vague-migrate`；发布包需要同时包含这四个程序。

## 配置版本、迁移与密钥保护

- **配置版本与自动迁移**：自 `v3.0.0` 起，应用通过 `data/version` 记录配置版本。启动时如版本文件缺失或低于当前程序版本，会自动调用同目录的 `vague-migrate` 执行链式迁移；若 `data/version` 高于当前程序版本，或迁移失败/缺失 `vague-migrate`，程序会弹窗提示并中止启动。
- **请勿删除 `data/.master.key`**：应用数据目录（Windows 为程序同级 `data/`，Linux/macOS 为 `~/.config/vague/data/`）下的 `.master.key` 是本机主密钥，用于以 AES-256-GCM 加解密 `data/app.yaml` 中的敏感字段（如订阅链接）和 `data/configs/*` 配置文件；Windows 下由系统 DPAPI 保护，Linux/macOS 下受限 `0600` 权限。该文件一旦删除或丢失，已有密文配置将无法解密，且程序不会重新生成覆盖它，请勿手动删除或跨设备随意覆盖。

## 主界面关闭、单实例与系统托盘

- **单实例与唤起**：Release 构建启用单实例互斥与本地 IPC 唤醒，再次启动时将已运行实例的窗口从托盘或最小化状态恢复并激活置前（非永久置顶）；Debug 构建支持多开。
- 点击主界面关闭按钮只会将窗口隐藏到系统托盘，vague 和代理/核心服务仍会继续运行。
- 点击托盘图标，或在托盘菜单中选择“显示主界面”，可以恢复主界面。
- 如需真正退出应用，请在托盘菜单中选择“退出”。该操作会停止代理与核心服务并退出 vague。

### Linux GNOME 托盘插件

GNOME Shell 默认不显示 AppIndicator/KStatusNotifierItem 托盘项目。请安装并启用 [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/) 扩展。

安装后可使用以下命令启用扩展：

```bash
gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com
```

也可以通过发行版的软件包管理器搜索并安装 `gnome-shell-extension-appindicator`。首次安装扩展或更新 GNOME Shell 后，请按提示重新登录；X11 会话也可以使用 `Alt`+`F2`，输入 `r` 后回车重启 GNOME Shell。启动 vague 后，托盘图标应显示在 GNOME 顶栏中。

### Linux AppImage 的 TUN 运行依赖

Linux TUN 防泄漏规则通过 `nftables` crate 调用宿主的 `nft` 命令，要求宿主安装 nftables 0.9.3 或更高版本，并能在提权进程的系统 `PATH` 中解析到 `nft`（通常位于 `/usr/sbin/nft` 或 `/usr/bin/nft`）。AppImage 启动脚本会把 `/usr/sbin`、`/usr/bin`、`/sbin` 和 `/bin` 加入应用进程的 `PATH`；Linux 提权使用 `pkexec`，它会清理调用进程环境，因此提权 helper 仍依赖宿主系统路径中的 `nft`。缺少该命令或版本过旧时，Linux TUN 防泄漏规则无法安装或清理。

## 临时措施

以下内容为当前依赖或上游缺陷的临时兼容方案，满足对应移除条件并验证通过后应及时清理。

### Windows 命名管道兼容说明

在 Windows 11 26H2（Build `26300.10251`）等环境下，`mio 1.2.2` / `1.2.5` 的 Windows 命名管道 `read_done` 未过滤异步完成的 `ERROR_PIPE_LISTENING`（OS 错误码 `536`，见上游 [tokio-rs/mio#2055](https://github.com/tokio-rs/mio/issues/2055)），会导致服务端首帧读取失败并触发“网络模块控制会话认证失败”。

- **临时措施**：在 `crates/vague-ipc/src/protocol/transport.rs` 通过 `#[cfg(windows)]` 私有 `TransportStream` 包装层在收到首字节前对该错误有界重读（最多 2 次）；Unix 平台无额外开销。
- **移除条件**：待上游 `mio` 发布包含 [PR #2058](https://github.com/tokio-rs/mio/pull/2058) 或以其他方式处理了 issue #2055 的版本，升级并在受影响 Windows 环境验证通过后，移除该临时包装层。

### `gpui-tray` 与 `gpui-kit 1.1.0` 依赖对齐（`gpui-pre-shim`）

`gpui-tray 0.3.0` 默认依赖 `gpui 0.2.2`，与 `gpui-kit 1.1.0` 的 `gpui = "=0.3.0"` 冲突（且 `menu-state` 在 `gpui 0.2.2` 下缺 `MenuItem::is_checked` / `is_disabled`）；启用 `gpui-kit` feature 时，`gpui-tray` 绑定的是 `gpui-pre 0.3.4`，与官方 `gpui = "=0.3.0"` 包名不一致。

- **临时措施**：在工作区 `Cargo.toml` 中锁死 `gpui-kit = "=1.1.0"`，并通过 `[patch.crates-io]` 将 `gpui-pre` 重定向到本地壳包 `crates/gpui-pre-shim`（`name = "gpui-pre"`、`version = "0.3.4"`，仅含 `pub use gpui::*;` 重导出 `gpui = "=0.3.0"`）。
- **移除条件**：待 `gpui-tray` 发布直接适配官方 `gpui 0.3`（与升级后的 `gpui-kit` 版本对齐）的正式版本，升级并在三端编译与托盘交互验证通过后，移除 `Cargo.toml` 中的 `[patch.crates-io]` `gpui-pre` 补丁、删除 `crates/gpui-pre-shim/` 目录，并解除 `gpui-kit = "=1.1.0"` 的精确锁版本。

### `gpui-kit 1.1.0` Windows 默认图标缺失

`gpui-kit-assets 1.1.0` 的 `build.rs` 使用 `#[derive(rust_embed::RustEmbed)]` 配合 `#[include = "icons/...svg"]` 生成默认 `Assets`，在 Windows 构建下默认图标集几乎未嵌入（如标题栏最小化/最大化/关闭按钮无图标、单选框选中无对勾）。

- **临时措施**：在 `crates/vague/src/ui/assets.rs` 中通过 `gpui_kit::assets::icon_assets!`（`include_bytes!` 编译期静态嵌入）打包高频图标为 `BundledIcons`，并由 `AppAssets` 优先查询 `BundledIcons`，未命中再回退至 `gpui_kit::assets::Assets`。
- **移除条件**：待上游 `gpui-kit-assets` 修复 Windows 下默认 `Assets` 图标漏打包问题，升级并验证 Windows 下标题栏控制按钮、单选框及高频图标正常渲染后，移除 `BundledIcons` 显式打包与 `AppAssets` 回退包装，改为直接使用默认 `Assets`。

### `gpui-kit 1.1.0` Linux 可变 CJK 字体字重偏细

`gpui_renderer_wgpu 0.3.0`（由 `gpui-kit 1.1.0` 引入）在 `src/cosmic_text_system.rs` 中硬编码请求 `cosmic_text::Weight::NORMAL`，未传递可变字体轴 `wght`，导致在 Fedora 44 等预装可变字体 `NotoSansCJK-VF.ttc`（`style=Thin,Regular`）的系统上中文笔画落入 `Thin (100)` 实例。

- **临时措施**：在 `crates/vague/src/ui/theme.rs` 的 `#[cfg(target_os = "linux")] apply_platform_font` 中，初始化主题时按序探测并优先选用不含 `Thin` 实例的已安装 CJK 字体（`Source Han Sans SC`、`WenQuanYi Zen Hei`、`WenQuanYi Micro Hei`、`Noto Sans Mono CJK SC`、`Droid Sans Fallback`）。
- **移除条件**：待上游 `gpui` / `gpui_renderer_wgpu` 修复可变字体 `wght` 轴映射，升级并在 Fedora 44 等预装 `NotoSansCJK-VF.ttc` 的系统上验证默认中文字重正常后，移除 `apply_platform_font` 中的 Linux 字体回退逻辑。

## 覆写数组 key 规则与配置合并顺序

多份启用的配置按 `sort` 升序（正序）依次合并，靠后的配置覆盖靠前的配置，数组合并指令也会按正序依次叠加；合并时输出合并明细日志（仅在合并时生效，不会写入最终的 `config.yaml`）。

覆写或配置文件中的数组字段默认由后者整体替换前者。如需在已有数组上增删元素，可使用以下兄弟键指令：

- `key`：整体替换 `key` 数组（默认行为）。
- `key::^`：将数组元素前置到 `key` 数组开头。
- `key::$`：将数组元素追加到 `key` 数组末尾。
- `key::N`（`N` 为非负整数）：将数组元素插入到 `key` 数组第 `N` 个索引之后；当 `N` 大于或等于当前长度时追加到末尾；`key` 不存在或不是数组时按空数组处理。

上述指令支持任意嵌套层级。同一合并层中先处理普通键，再处理指令键，确保替换先于插入生效。

## 主要依赖与致谢

本项目使用或参考以下开源项目：

| 项目 | 用途 | 来源 |
| --- | --- | --- |
| [gpui-kit](https://gpui-kit.com/) | 桌面用户界面框架与组件库 | [gpui-kit.com](https://gpui-kit.com/) |
| [gpui-tray](https://crates.io/crates/gpui-tray) | 跨平台系统托盘集成 | [crates.io](https://crates.io/crates/gpui-tray) |
| [mihomo](https://github.com/MetaCubeX/mihomo) | Clash 兼容的代理核心 | [官方文档](https://wiki.metacubex.one/) |
| [clash-verge-rev/sysproxy-rs](https://github.com/clash-verge-rev/sysproxy-rs) | 系统代理设置 | [GitHub](https://github.com/clash-verge-rev/sysproxy-rs/) |

感谢上述项目及其贡献者。

## 许可证

本项目自身代码以 [MIT License](LICENSE) 发布。

第三方依赖、核心程序、图标及其他外部资源不受本项目 MIT License 自动覆盖，具体许可条款以各自上游项目为准。

# vague

<p align="center">
  <a href="https://slint.dev/"><img src="https://slint.dev/logo/MadeWithSlint-logo-light.svg" alt="Made with Slint"></a>
</p>

基于 Rust 和 Slint 构建的 Mihomo/Clash 桌面客户端，提供配置管理、代理与策略组、规则、连接追踪、日志、系统代理、TUN 与自动代理探测等功能。

## Slint 署名

本项目使用 [Slint](https://github.com/slint-ui/slint) 构建桌面用户界面，并依据 [Slint Royalty-free Desktop, Mobile, and Web Applications License](https://slint.dev/agreements/slint-royalty-free-license.pdf) 在本公开页面展示官方 `#MadeWithSlint` 署名徽章。徽章使用遵循 [Slint Brand Guidelines](https://slint.dev/brand-guidelines)。

## 构建与运行

需要安装 Rust stable 工具链，并准备兼容的核心可执行文件（要求 Mihomo/Clash 核心版本 `>= v1.19.34`，以支持 Shadowsocks 2022 多用户监听；当前路由架构不支持 `proxy-providers`）。在项目根目录执行：

```bash
cargo run
```

构建发布版本：

```bash
cargo build --workspace --release --bins
```

该命令会在 `target/release/` 下生成主程序 `vague` 和独立提权辅助程序 `vague-helper`；发布包需要同时包含这两个程序。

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
| [Slint](https://github.com/slint-ui/slint) | 声明式桌面用户界面框架 | [slint.dev](https://slint.dev/) |
| [slintcn](https://github.com/zero-sq/slintcn) | Slint UI 组件注册表及组件来源 | [文档](https://zero-sq.github.io/slintcn/) |
| [lucide-slint](https://github.com/cnlancehu/lucide-slint) | Slint 图标库 | [crates.io](https://crates.io/crates/lucide-slint) |
| [mihomo](https://github.com/MetaCubeX/mihomo) | Clash 兼容的代理核心 | [官方文档](https://wiki.metacubex.one/) |
| [clash-verge-rev/sysproxy-rs](https://github.com/clash-verge-rev/sysproxy-rs) | 系统代理设置 | [GitHub](https://github.com/clash-verge-rev/sysproxy-rs/) |

感谢上述项目及其贡献者。

## 许可证

本项目自身代码以 [MIT License](LICENSE) 发布。

第三方依赖、核心程序、图标及其他外部资源不受本项目 MIT License 自动覆盖，具体许可条款以各自上游项目为准。

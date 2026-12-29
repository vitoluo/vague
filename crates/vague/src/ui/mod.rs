// 新版桌面 UI 模块：基于 gpui-kit 与 gpui-tray 承载主窗口、主题、托盘与业务页面。

mod assets;
mod bootstrap;
mod bridge;
mod components;
mod pages;
mod shell;
mod speed_stats;
mod speed_stats_state;
mod state;
mod theme;
mod tray;

pub fn run() -> Result<(), anyhow::Error> {
    let env = bootstrap::prepare()?;
    shell::run(env)
}

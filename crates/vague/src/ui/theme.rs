// 双主题令牌与字体初始化：维护浅色（瓷白基准）与深色（深空黑基准）扁平无阴影语义色板，
// 同步系统外观变化，并在 Linux 规避可变 CJK 字体 Thin 问题。

use gpui_kit::component::{Theme, ThemeMode as KitThemeMode};
#[cfg(target_os = "linux")]
use gpui_kit::SharedString;
use gpui_kit::{App, Hsla, Window, hsla, px, rgb, transparent_black};

use crate::config::app_config::ThemeMode;

// 跨主题共享常驻色（网络图表上行色独立于品牌语义色，保持上传/下载曲线可辨识）。
const NET_UP_HEX: u32 = 0x3b82f6;

/// 项目双主题语义色板：统一表面阶梯、1px 描边与交互对比度令牌。
pub(crate) struct VaguePalette {
    pub(crate) canvas: Hsla,
    pub(crate) surface_1: Hsla,
    pub(crate) surface_2: Hsla,
    pub(crate) surface_3: Hsla,
    pub(crate) surface_4: Hsla,
    pub(crate) surface_elevated: Hsla,
    pub(crate) hairline: Hsla,
    pub(crate) hairline_strong: Hsla,
    pub(crate) edge_subtle: Hsla,
    pub(crate) edge_strong: Hsla,
    pub(crate) edge_hover: Hsla,
    pub(crate) tab_track_bg: Hsla,
    pub(crate) tab_active_bg: Hsla,
    pub(crate) nav_active_bg: Hsla,
    pub(crate) tertiary_hover_bg: Hsla,
    pub(crate) tertiary_active_bg: Hsla,
    pub(crate) ink: Hsla,
    pub(crate) ink_subtle: Hsla,
    pub(crate) ink_tertiary: Hsla,
    pub(crate) inverse_ink: Hsla,
    pub(crate) primary: Hsla,
    pub(crate) primary_hover: Hsla,
    pub(crate) primary_pressed: Hsla,
    pub(crate) primary_focus: Hsla,
    pub(crate) primary_soft: Hsla,
    pub(crate) on_primary: Hsla,
    pub(crate) success: Hsla,
    pub(crate) warning: Hsla,
    pub(crate) danger: Hsla,
    pub(crate) overlay: Hsla,
    pub(crate) scroll: Hsla,
    pub(crate) scroll_focus: Hsla,
}

fn palette_for_mode(dark: bool) -> VaguePalette {
    if dark {
        VaguePalette {
            canvas: Hsla::from(rgb(0x010102)),
            surface_1: Hsla::from(rgb(0x0f1011)),
            surface_2: Hsla::from(rgb(0x141516)),
            surface_3: Hsla::from(rgb(0x18191a)),
            surface_4: Hsla::from(rgb(0x191a1b)),
            surface_elevated: Hsla::from(rgb(0x0c0d0e)),
            hairline: Hsla::from(rgb(0x23252a)),
            hairline_strong: Hsla::from(rgb(0x34343a)),
            edge_subtle: Hsla::from(rgb(0x23252a)),
            edge_strong: Hsla::from(rgb(0x34343a)),
            edge_hover: Hsla::from(rgb(0x464952)),
            tab_track_bg: Hsla::from(rgb(0x141517)),
            tab_active_bg: Hsla::from(rgb(0x23252b)),
            nav_active_bg: Hsla::from(rgb(0x202228)),
            tertiary_hover_bg: Hsla::from(rgb(0x202228)),
            tertiary_active_bg: Hsla::from(rgb(0x2a2d35)),
            ink: Hsla::from(rgb(0xf7f8f8)),
            ink_subtle: Hsla::from(rgb(0x8a8f98)),
            ink_tertiary: Hsla::from(rgb(0x62666d)),
            inverse_ink: Hsla::from(rgb(0x000000)),
            primary: Hsla::from(rgb(0x5e6ad2)),
            primary_hover: Hsla::from(rgb(0x828fff)),
            primary_pressed: Hsla::from(rgb(0x5e69d1)),
            primary_focus: Hsla::from(rgb(0x5e69d1)),
            primary_soft: Hsla::from(rgb(0x5e6ad2).opacity(0.14)),
            on_primary: Hsla::from(rgb(0xffffff)),
            success: Hsla::from(rgb(0x27a644)),
            warning: Hsla::from(rgb(0xf2c94c)),
            danger: Hsla::from(rgb(0xeb5757)),
            overlay: Hsla::from(rgb(0x000000).opacity(0.68)),
            scroll: hsla(0.0, 0.0, 1.0, 0.20),
            scroll_focus: hsla(0.0, 0.0, 1.0, 0.40),
        }
    } else {
        VaguePalette {
            canvas: Hsla::from(rgb(0xfcfcfd)),
            surface_1: Hsla::from(rgb(0xf5f6f8)),
            surface_2: Hsla::from(rgb(0xeef0f4)),
            surface_3: Hsla::from(rgb(0xe5e8ee)),
            surface_4: Hsla::from(rgb(0xdcdfe7)),
            surface_elevated: Hsla::from(rgb(0xffffff)),
            hairline: Hsla::from(rgb(0xe3e6ec)),
            hairline_strong: Hsla::from(rgb(0xcdd2dc)),
            edge_subtle: Hsla::from(rgb(0xe2e5ec)),
            edge_strong: Hsla::from(rgb(0xc9cfd9)),
            edge_hover: Hsla::from(rgb(0xaeb6c4)),
            tab_track_bg: Hsla::from(rgb(0xebedf2)),
            tab_active_bg: Hsla::from(rgb(0xffffff)),
            nav_active_bg: Hsla::from(rgb(0xffffff)),
            tertiary_hover_bg: Hsla::from(rgb(0xe5e8ee)),
            tertiary_active_bg: Hsla::from(rgb(0xdcdfe7)),
            ink: Hsla::from(rgb(0x0e1015)),
            ink_subtle: Hsla::from(rgb(0x5c6370)),
            ink_tertiary: Hsla::from(rgb(0x6c727f)),
            inverse_ink: Hsla::from(rgb(0xf7f8f8)),
            primary: Hsla::from(rgb(0x525dc4)),
            primary_hover: Hsla::from(rgb(0x434db2)),
            primary_pressed: Hsla::from(rgb(0x3c45a3)),
            primary_focus: Hsla::from(rgb(0x5e6ad2)),
            primary_soft: Hsla::from(rgb(0xeef0fc)),
            on_primary: Hsla::from(rgb(0xffffff)),
            success: Hsla::from(rgb(0x1a7f37)),
            warning: Hsla::from(rgb(0xb47700)),
            danger: Hsla::from(rgb(0xc9372c)),
            overlay: Hsla::from(rgb(0x0e1015).opacity(0.36)),
            scroll: hsla(0.0, 0.0, 0.0, 0.12),
            scroll_focus: hsla(0.0, 0.0, 0.0, 0.30),
        }
    }
}

pub(crate) fn palette(cx: &App) -> VaguePalette {
    palette_for_mode(Theme::global(cx).is_dark())
}

/// 按当前设置将主题应用到全局与指定窗口。
pub(crate) fn apply_theme(mode: ThemeMode, window: Option<&mut Window>, cx: &mut App) {
    match mode {
        ThemeMode::System => {
            if let Some(window) = window {
                Theme::sync_system_appearance(Some(window), cx);
            } else {
                let is_dark = match vague_platform::is_dark_mode() {
                    Ok(dark) => dark,
                    Err(error) => {
                        crate::log::error(format_args!("检测系统主题失败：{error}"));
                        false
                    }
                };
                let target = if is_dark {
                    KitThemeMode::Dark
                } else {
                    KitThemeMode::Light
                };
                Theme::change(target, None, cx);
            }
        }
        ThemeMode::Light => Theme::change(KitThemeMode::Light, window, cx),
        ThemeMode::Dark => Theme::change(KitThemeMode::Dark, window, cx),
    }
    apply_vague_palette(cx);
    apply_platform_font(cx);
    cx.refresh_windows();
}

/// 通过 `Theme::update` 统一覆盖组件令牌、几何圆角与零阴影策略，保持 tokens 与 Base 同步。
fn apply_vague_palette(cx: &mut App) {
    let dark = Theme::global(cx).is_dark();
    let p = palette_for_mode(dark);
    let success_hover = p.success.opacity(0.88);
    let success_active = p.success.opacity(0.76);
    let warning_hover = p.warning.opacity(0.88);
    let warning_active = p.warning.opacity(0.76);
    let warning_fg = if dark { p.inverse_ink } else { p.ink };
    let danger_hover = p.danger.opacity(0.88);
    let danger_active = p.danger.opacity(0.76);
    let net_up = Hsla::from(rgb(NET_UP_HEX));

    Theme::update(cx, |theme| {
        #[cfg(target_os = "linux")]
        {
            theme.window_radius = px(10.0);
        }
        theme.shadow = false;
        theme.focus_ring = true;
        theme.radius = px(8.0);
        theme.radius_lg = px(12.0);

        let colors = &mut theme.colors;

        // 画布、表面与 1px 结构描边。
        colors.background = p.canvas;
        colors.border = p.edge_subtle;
        colors.input = p.edge_strong;
        colors.drag_border = p.edge_hover;
        colors.drop_target = p.primary_soft;
        colors.popover = p.surface_elevated;
        colors.popover_foreground = p.ink;
        colors.overlay = p.overlay;
        colors.window_border = p.hairline;
        colors.group_box = p.surface_1;
        colors.group_box_foreground = p.ink;
        colors.description_list_label = p.surface_1;
        colors.description_list_label_foreground = p.ink_subtle;
        colors.accordion = transparent_black();

        // 标题栏与侧边栏（共享 surface-1）。
        colors.title_bar = p.surface_1;
        colors.title_bar_border = p.surface_1;
        colors.sidebar = p.surface_1;
        colors.sidebar_border = p.hairline;
        colors.sidebar_foreground = p.ink_subtle;
        colors.sidebar_accent = p.nav_active_bg;
        colors.sidebar_accent_foreground = p.ink;
        colors.sidebar_primary = p.primary;
        colors.sidebar_primary_foreground = p.on_primary;

        // 文字与交互态（tertiary hover 跨两阶拉出对比）。
        colors.foreground = p.ink;
        colors.muted = p.surface_2;
        colors.muted_foreground = p.ink_subtle;
        colors.accent = p.tertiary_hover_bg;
        colors.accent_foreground = p.ink;
        colors.caret = p.ink;
        colors.ring = p.primary_focus;
        colors.selection = p.primary_soft;

        // 次级表面与开关。
        colors.secondary = p.surface_2;
        colors.secondary_hover = p.surface_3;
        colors.secondary_active = p.surface_4;
        colors.secondary_foreground = p.ink;
        colors.switch = if dark { p.hairline_strong } else { p.edge_strong };
        colors.switch_thumb = p.on_primary;

        // 品牌强调色与按钮（Light hover 加深 / Dark hover 提亮）。
        colors.primary = p.primary;
        colors.primary_hover = p.primary_hover;
        colors.primary_active = p.primary_pressed;
        colors.primary_foreground = p.on_primary;
        colors.button = p.surface_elevated;
        colors.button_hover = p.surface_1;
        colors.button_active = p.tertiary_active_bg;
        colors.button_foreground = p.ink;
        colors.button_primary = p.primary;
        colors.button_primary_hover = p.primary_hover;
        colors.button_primary_active = p.primary_pressed;
        colors.button_primary_foreground = p.on_primary;
        colors.button_secondary = p.surface_elevated;
        colors.button_secondary_hover = p.surface_1;
        colors.button_secondary_active = p.surface_2;
        colors.button_secondary_foreground = p.ink;
        colors.button_danger = p.danger;
        colors.button_danger_hover = danger_hover;
        colors.button_danger_active = danger_active;
        colors.button_danger_foreground = p.on_primary;
        colors.button_success = p.success;
        colors.button_success_hover = success_hover;
        colors.button_success_active = success_active;
        colors.button_success_foreground = p.on_primary;
        colors.button_warning = p.warning;
        colors.button_warning_hover = warning_hover;
        colors.button_warning_active = warning_active;
        colors.button_warning_foreground = warning_fg;
        colors.button_info = p.primary;
        colors.button_info_hover = p.primary_hover;
        colors.button_info_active = p.primary_pressed;
        colors.button_info_foreground = p.on_primary;
        colors.progress_bar = p.primary;
        colors.slider_bar = p.primary;
        colors.slider_thumb = p.on_primary;
        colors.link = p.primary;
        colors.link_hover = p.primary_hover;
        colors.link_active = p.primary_pressed;

        // 语义色。
        colors.success = p.success;
        colors.success_hover = success_hover;
        colors.success_active = success_active;
        colors.success_foreground = p.on_primary;
        colors.warning = p.warning;
        colors.warning_hover = warning_hover;
        colors.warning_active = warning_active;
        colors.warning_foreground = warning_fg;
        colors.danger = p.danger;
        colors.danger_hover = danger_hover;
        colors.danger_active = danger_active;
        colors.danger_foreground = p.on_primary;
        colors.info = p.primary;
        colors.info_hover = p.primary_hover;
        colors.info_active = p.primary_pressed;
        colors.info_foreground = p.on_primary;
        colors.blue = net_up;
        colors.green = p.success;
        colors.red = p.danger;
        colors.yellow = p.warning;

        // 列表、表格与页签（Dark 选中 Tab 提亮至 #23252b）。
        colors.list = p.canvas;
        colors.list_even = p.surface_1;
        colors.list_head = p.surface_2;
        colors.list_hover = p.surface_1;
        colors.list_active = p.primary_soft;
        colors.list_active_border = p.primary;
        colors.list_highlight_foreground = p.ink;
        colors.table = p.canvas;
        colors.table_even = p.surface_1;
        colors.table_head = transparent_black();
        colors.table_head_foreground = p.ink;
        colors.table_hover = p.surface_1;
        colors.table_row_border = p.hairline;
        colors.table_active = p.primary_soft;
        colors.table_active_border = p.primary;
        colors.tab_bar = p.canvas;
        colors.tab_bar_segmented = p.tab_track_bg;
        colors.tab = transparent_black();
        colors.tab_active = p.tab_active_bg;
        colors.tab_foreground = p.ink_subtle;
        colors.tab_active_foreground = p.ink;

        // 滚动条。
        colors.scrollbar = transparent_black();
        colors.scrollbar_thumb = p.scroll;
        colors.scrollbar_thumb_hover = p.scroll_focus;
    });
}

/// 在 Linux 上优先选取不含 Thin 实例的已安装 CJK 字体，防止可变字体落入极细字重。
#[cfg(target_os = "linux")]
fn apply_platform_font(cx: &mut App) {
    const CANDIDATES: &[&str] = &[
        "Source Han Sans SC",
        "WenQuanYi Zen Hei",
        "WenQuanYi Micro Hei",
        "Noto Sans Mono CJK SC",
        "Droid Sans Fallback",
    ];
    let available = cx.text_system().all_font_names();
    let Some(picked) = CANDIDATES
        .iter()
        .find(|name| available.iter().any(|font| font == *name))
    else {
        return;
    };
    let family = SharedString::from(*picked);
    Theme::update(cx, |theme| {
        theme.font_family = family;
    });
}

#[cfg(not(target_os = "linux"))]
fn apply_platform_font(_cx: &mut App) {}

#[cfg(test)]
#[path = "theme_test.rs"]
mod tests;

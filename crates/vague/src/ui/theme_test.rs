// 双主题令牌单元测试：校验 Light/Dark 色值、交互明暗方向及关键文本 WCAG 对比度。

use gpui_kit::{Hsla, Rgba};

use super::palette_for_mode;

fn hex_of(color: Hsla) -> u32 {
    let rgba = Rgba::from(color);
    let r = (rgba.r.clamp(0.0, 1.0) * 255.0).round() as u32;
    let g = (rgba.g.clamp(0.0, 1.0) * 255.0).round() as u32;
    let b = (rgba.b.clamp(0.0, 1.0) * 255.0).round() as u32;
    (r << 16) | (g << 8) | b
}

fn luminance(color: Hsla) -> f32 {
    let rgba = Rgba::from(color);
    let linear = |c: f32| {
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(rgba.r) + 0.7152 * linear(rgba.g) + 0.0722 * linear(rgba.b)
}

fn contrast_ratio(a: Hsla, b: Hsla) -> f32 {
    let (hi, lo) = {
        let la = luminance(a);
        let lb = luminance(b);
        if la >= lb { (la, lb) } else { (lb, la) }
    };
    (hi + 0.05) / (lo + 0.05)
}

#[test]
fn light_palette_matches_design_spec() {
    let p = palette_for_mode(false);
    assert_eq!(hex_of(p.primary), 0x525dc4);
    assert_eq!(hex_of(p.primary_hover), 0x434db2);
    assert_eq!(hex_of(p.primary_pressed), 0x3c45a3);
    assert_eq!(hex_of(p.primary_focus), 0x5e6ad2);
    assert_eq!(hex_of(p.primary_soft), 0xeef0fc);
    assert_eq!(hex_of(p.canvas), 0xfcfcfd);
    assert_eq!(hex_of(p.surface_1), 0xf5f6f8);
    assert_eq!(hex_of(p.surface_2), 0xeef0f4);
    assert_eq!(hex_of(p.surface_3), 0xe5e8ee);
    assert_eq!(hex_of(p.surface_4), 0xdcdfe7);
    assert_eq!(hex_of(p.surface_elevated), 0xffffff);
    assert_eq!(hex_of(p.edge_subtle), 0xe2e5ec);
    assert_eq!(hex_of(p.edge_strong), 0xc9cfd9);
    assert_eq!(hex_of(p.edge_hover), 0xaeb6c4);
    assert_eq!(hex_of(p.tab_track_bg), 0xebedf2);
    assert_eq!(hex_of(p.tab_active_bg), 0xffffff);
    assert_eq!(hex_of(p.nav_active_bg), 0xffffff);
    assert_eq!(hex_of(p.ink), 0x0e1015);
    assert_eq!(hex_of(p.ink_subtle), 0x5c6370);
    assert_eq!(hex_of(p.ink_tertiary), 0x6c727f);
    assert_eq!(hex_of(p.success), 0x1a7f37);
    assert_eq!(hex_of(p.warning), 0xb47700);
    assert_eq!(hex_of(p.danger), 0xc9372c);
}

#[test]
fn dark_palette_matches_design_spec() {
    let p = palette_for_mode(true);
    assert_eq!(hex_of(p.primary), 0x5e6ad2);
    assert_eq!(hex_of(p.primary_hover), 0x828fff);
    assert_eq!(hex_of(p.primary_pressed), 0x5e69d1);
    assert_eq!(hex_of(p.primary_focus), 0x5e69d1);
    assert_eq!(hex_of(p.canvas), 0x010102);
    assert_eq!(hex_of(p.surface_1), 0x0f1011);
    assert_eq!(hex_of(p.surface_2), 0x141516);
    assert_eq!(hex_of(p.surface_3), 0x18191a);
    assert_eq!(hex_of(p.surface_4), 0x191a1b);
    assert_eq!(hex_of(p.surface_elevated), 0x0c0d0e);
    assert_eq!(hex_of(p.edge_subtle), 0x23252a);
    assert_eq!(hex_of(p.edge_strong), 0x34343a);
    assert_eq!(hex_of(p.edge_hover), 0x464952);
    assert_eq!(hex_of(p.tab_track_bg), 0x141517);
    assert_eq!(hex_of(p.tab_active_bg), 0x23252b);
    assert_eq!(hex_of(p.nav_active_bg), 0x202228);
    assert_eq!(hex_of(p.ink), 0xf7f8f8);
    assert_eq!(hex_of(p.ink_subtle), 0x8a8f98);
    assert_eq!(hex_of(p.ink_tertiary), 0x62666d);
    assert_eq!(hex_of(p.success), 0x27a644);
    assert_eq!(hex_of(p.warning), 0xf2c94c);
    assert_eq!(hex_of(p.danger), 0xeb5757);
}

#[test]
fn interactive_luminance_direction_and_wcag_contrast() {
    let light = palette_for_mode(false);
    let dark = palette_for_mode(true);

    // Light 主按钮 hover 必须加深，Dark 主按钮 hover 必须提亮。
    assert!(luminance(light.primary_hover) < luminance(light.primary));
    assert!(luminance(dark.primary_hover) > luminance(dark.primary));

    // Dark 选中 Tab 必须高于轨道亮度，避免零阴影下塌陷。
    assert!(luminance(dark.tab_active_bg) > luminance(dark.tab_track_bg));

    // 核心文本与按钮对比度 >= 4.5:1。
    assert!(contrast_ratio(light.on_primary, light.primary) >= 4.5);
    assert!(contrast_ratio(light.on_primary, light.primary_hover) >= 4.5);
    assert!(contrast_ratio(light.ink, light.canvas) >= 4.5);
    assert!(contrast_ratio(light.ink_subtle, light.canvas) >= 4.5);
    assert!(contrast_ratio(light.ink_tertiary, light.canvas) >= 4.5);
    assert!(contrast_ratio(dark.on_primary, dark.primary) >= 4.5);
    assert!(contrast_ratio(dark.ink, dark.canvas) >= 4.5);
    assert!(contrast_ratio(dark.ink_subtle, dark.canvas) >= 4.5);
}

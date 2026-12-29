// 设置页「代理设置 -> GeoData」手风琴区块渲染与输入框管理。

use gpui_kit::component::Disableable as _;
use gpui_kit::component::input::{Input, InputState, NumberInput};
use gpui_kit::component::v_flex;
use gpui_kit::{Context, Entity, IntoElement, ParentElement as _, Styled as _, Window, div, px};
use vague_rule::proxy_config::{DEFAULT_GEOIP_URL, DEFAULT_GEOSITE_URL};

use super::tabs_view::CONTROL_WIDTH;
use super::view::{SettingsPageView, make_input, wire_text_sync};
use super::{SharedSettingsState, lock_state};
use crate::ui::components::form_row::form_row;

pub(super) struct GeoDataInputs {
    pub(super) geoip_url: Entity<InputState>,
    pub(super) geosite_url: Entity<InputState>,
    pub(super) update_interval_days: Entity<InputState>,
}

impl GeoDataInputs {
    pub(super) fn new(
        state: &SharedSettingsState,
        draft: &super::draft::TextDraft,
        window: &mut Window,
        cx: &mut Context<SettingsPageView>,
    ) -> Self {
        let geoip_url = make_input(&draft.geodata_geoip_url, DEFAULT_GEOIP_URL, window, cx);
        let geosite_url = make_input(&draft.geodata_geosite_url, DEFAULT_GEOSITE_URL, window, cx);
        let update_interval_days =
            make_input(&draft.geodata_update_interval_days, "7", window, cx);
        wire_text_sync(state, &geoip_url, |t, v| t.geodata_geoip_url = v, cx);
        wire_text_sync(state, &geosite_url, |t, v| t.geodata_geosite_url = v, cx);
        wire_text_sync(
            state,
            &update_interval_days,
            |t, v| t.geodata_update_interval_days = v,
            cx,
        );
        Self {
            geoip_url,
            geosite_url,
            update_interval_days,
        }
    }
}

pub(super) fn render_geodata_section(
    state: &SharedSettingsState,
    inputs: &GeoDataInputs,
    cx: &mut Context<SettingsPageView>,
) -> gpui_kit::AnyElement {
    let busy = {
        let v = lock_state(state);
        v.applying_settings || v.operation_busy
    };

    v_flex()
        .w_full()
        .child(form_row(
            "geoip",
            None,
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(&inputs.geoip_url).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "geosite",
            None,
            div()
                .w(px(CONTROL_WIDTH))
                .child(Input::new(&inputs.geosite_url).disabled(busy)),
            cx,
        ))
        .child(form_row(
            "自动更新",
            Some("单位（天）"),
            div().w(px(CONTROL_WIDTH)).child(
                NumberInput::new(&inputs.update_interval_days)
                    .stepper(false)
                    .disabled(busy),
            ),
            cx,
        ))
        .into_any_element()
}

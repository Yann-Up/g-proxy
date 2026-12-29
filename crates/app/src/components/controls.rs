use gpui_kit::base::h_flex;
use gpui_kit::component::button::*;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Selectable, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::CoreLifecycleState;

use crate::theme;

pub(crate) fn core_state_label(state: CoreLifecycleState) -> &'static str {
    match state {
        CoreLifecycleState::Stopped => crate::i18n::tr("已停止", "Stopped"),
        CoreLifecycleState::Starting => crate::i18n::tr("启动中", "Starting"),
        CoreLifecycleState::Running => crate::i18n::tr("运行中", "Running"),
        CoreLifecycleState::Restarting { .. } => crate::i18n::tr("重启中", "Restarting"),
        CoreLifecycleState::Stopping => crate::i18n::tr("停止中", "Stopping"),
        CoreLifecycleState::Crashed => crate::i18n::tr("异常退出", "Crashed"),
    }
}

pub(crate) fn capsule_switch(id: impl Into<ElementId>, checked: bool, color: u32) -> Switch {
    Switch::new(id).checked(checked).small().color(rgb(color))
}

pub(crate) fn segmented_filter_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    accessibility: impl Into<SharedString>,
    selected: bool,
) -> Button {
    let button = Button::new(id)
        .small()
        .h_9()
        .px_3()
        .label(label)
        .selected(selected)
        .aria_selected(selected)
        .accessibility_label(accessibility);
    if selected {
        button.primary()
    } else {
        button.secondary()
    }
}

pub(crate) fn segmented_bar() -> Div {
    h_flex()
        .gap_1()
        .rounded_full()
        .border_1()
        .border_color(rgb(theme::colors().border))
        .bg(rgb(theme::colors().surface_subtle))
        .p_1()
}

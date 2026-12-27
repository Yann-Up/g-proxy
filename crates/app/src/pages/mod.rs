pub(crate) mod connections;
pub(crate) mod logs;
pub(crate) mod profiles;
pub(crate) mod providers;
pub(crate) mod proxies;
pub(crate) mod rules;
pub(crate) mod settings;

use gpui_kit::base::v_flex;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::state::AppView;
use crate::state::Page;

impl AppView {
    pub(crate) fn render_content(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let page = match self.shell.page {
            Page::Proxies => self.render_proxies(cx),
            Page::Connections => self.render_connections(window, cx),
            Page::Profiles => self.render_profiles(cx),
            Page::Rules => self.render_rules(cx),
            Page::Logs => self.render_logs(cx),
            Page::Settings => self.render_settings(cx),
        };

        v_flex()
            .id(("main-scroll", self.shell.page as usize))
            .flex_1()
            .min_h_0()
            .w_full()
            .min_w_0()
            .overflow_y_scroll()
            .track_scroll(&self.shell.main_scroll_handle)
            .p_6()
            .gap_5()
            .when(
                self.shell.action_error.is_some() && self.shell.page != Page::Profiles,
                |this| this.child(self.render_action_error(cx)),
            )
            .child(page)
            .child(self.render_status_footer())
            .into_any_element()
    }
}

use std::collections::HashMap;

use gpui_kit::*;
use gpui_proxy_app_service::{
    AppError, CommandOutcome, NotificationLevel, ProxiesSnapshot, ProxyGroupSnapshot,
};

pub(crate) struct OptimisticSelection {
    node: String,
    selection_seq: u64,
    core_generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectionTicket {
    seq: u64,
    generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectionNotice {
    pub(crate) status: String,
    pub(crate) level: NotificationLevel,
    pub(crate) action_error: Option<String>,
}

#[derive(Default)]
pub(crate) struct NodeSelectionState {
    latest: HashMap<String, SelectionTicket>,
    optimistic: HashMap<String, OptimisticSelection>,
    pub(crate) action_error: Option<String>,
}

impl NodeSelectionState {
    pub(crate) fn begin(&mut self, group: &str, seq: u64, node: &str, generation: Option<String>) {
        self.latest.insert(
            group.to_owned(),
            SelectionTicket {
                seq,
                generation: generation.clone(),
            },
        );
        self.optimistic.insert(
            group.to_owned(),
            OptimisticSelection {
                node: node.to_owned(),
                selection_seq: seq,
                core_generation: generation,
            },
        );
        self.action_error = None;
    }

    pub(crate) fn prune(&mut self, proxies: &ProxiesSnapshot) {
        self.optimistic.retain(|group_name, opt| {
            if opt.core_generation != proxies.core_generation {
                return false;
            }
            proxies
                .find_group(group_name)
                .is_some_and(|group| group.selection_seq < opt.selection_seq)
        });
        self.latest
            .retain(|_, ticket| ticket.generation == proxies.core_generation);
    }

    #[cfg(test)]
    pub(crate) fn has_optimistic(&self, group: &str) -> bool {
        self.optimistic.contains_key(group)
    }

    pub(crate) fn display_selected<'a>(
        &'a self,
        group: &'a ProxyGroupSnapshot,
        current_gen: &Option<String>,
    ) -> Option<&'a str> {
        if let Some(opt) = self.optimistic.get(&group.name)
            && &opt.core_generation == current_gen
            && group.selection_seq < opt.selection_seq
        {
            return Some(opt.node.as_str());
        }
        group.selected.as_deref()
    }

    pub(crate) fn complete(
        &mut self,
        group: &str,
        completed_seq: u64,
        current_generation: &Option<String>,
        node: &str,
        result: Result<CommandOutcome, AppError>,
    ) -> Option<SelectionNotice> {
        let is_current = self.latest.get(group).is_some_and(|ticket| {
            ticket.seq == completed_seq && &ticket.generation == current_generation
        });
        if !is_current {
            return None;
        }
        self.latest.remove(group);
        if self
            .optimistic
            .get(group)
            .is_some_and(|opt| opt.selection_seq == completed_seq)
        {
            self.optimistic.remove(group);
        }
        Some(match result {
            Ok(CommandOutcome::NodeSelected(selected)) => {
                self.action_error = None;
                SelectionNotice {
                    status: format!("已切换 {} → {}", selected.group, selected.node),
                    level: NotificationLevel::Success,
                    action_error: None,
                }
            }
            Ok(_) => {
                self.action_error = None;
                SelectionNotice {
                    status: format!("{group} 的节点选择已合并到较新的请求"),
                    level: NotificationLevel::Info,
                    action_error: None,
                }
            }
            Err(err) => {
                let message = format!("切换到 {node} 失败：{}", err.message);
                self.action_error = Some(message.clone());
                SelectionNotice {
                    status: message,
                    level: NotificationLevel::Error,
                    action_error: self.action_error.clone(),
                }
            }
        })
    }
}

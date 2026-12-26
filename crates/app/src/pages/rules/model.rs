use std::sync::Arc;

use gpui_kit::*;
use gpui_proxy_app_service::RuleEntry;

#[cfg(test)]
use crate::components::table::sum_col_widths;
use crate::state::AppView;

pub(crate) const RULE_COL_WIDTHS: [f32; 4] = [76., 148., 220., 176.];

#[cfg(test)]
pub(crate) const RULE_TABLE_WIDTH: f32 = sum_col_widths(&RULE_COL_WIDTHS) + 32.0;

pub(crate) const RULE_ROW_H: f32 = 36.0;

pub(crate) const RULE_TABLE_H: f32 = 500.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleSort {
    Position,
    RuleType,
    Payload,
    Proxy,
}

pub(crate) fn rule_position(rule: &RuleEntry) -> usize {
    rule.position.saturating_add(1)
}

pub(crate) fn filter_sort_rules(
    rows: &[RuleEntry],
    query: &str,
    sort: RuleSort,
    ascending: bool,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let search_keys: Vec<String> = if q.is_empty() {
        Vec::new()
    } else {
        rows.iter()
            .map(|rule| {
                format!(
                    "{}\n{}\n{}\n{}",
                    rule.rule_type.to_lowercase(),
                    rule.payload.to_lowercase(),
                    rule.proxy.to_lowercase(),
                    rule_position(rule)
                )
            })
            .collect()
    };
    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(index, _)| q.is_empty() || search_keys[*index].contains(&q))
        .map(|(index, _)| index)
        .collect();

    indices.sort_by(|&a, &b| {
        let left = &rows[a];
        let right = &rows[b];
        let ordering = match sort {
            RuleSort::Position => rule_position(left).cmp(&rule_position(right)),
            RuleSort::RuleType => left.rule_type.cmp(&right.rule_type),
            RuleSort::Payload => left.payload.cmp(&right.payload),
            RuleSort::Proxy => left.proxy.cmp(&right.proxy),
        };
        let primary = if ascending {
            ordering
        } else {
            ordering.reverse()
        };
        primary.then_with(|| left.position.cmp(&right.position))
    });
    indices
}

impl RuleSort {
    pub(crate) const ALL: [Self; 4] = [Self::Position, Self::RuleType, Self::Payload, Self::Proxy];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Position => "序号",
            Self::RuleType => "类型",
            Self::Payload => "匹配内容",
            Self::Proxy => "目标策略",
        }
    }
}

impl AppView {
    pub(crate) fn rebuild_rule_cache(&mut self) {
        let rows = self.rules.rule_rows_cache.clone();
        let indices = filter_sort_rules(
            &rows,
            &self.rules.rule_query,
            self.rules.rule_sort,
            self.rules.rule_sort_asc,
        );
        self.rules.rule_filtered_cache = Arc::new(indices);
    }

    pub(crate) fn toggle_rule_sort(&mut self, sort: RuleSort, cx: &mut Context<Self>) {
        if self.rules.rule_sort == sort {
            self.rules.rule_sort_asc = !self.rules.rule_sort_asc;
        } else {
            self.rules.rule_sort = sort;
            self.rules.rule_sort_asc = true;
        }
        self.rebuild_rule_cache();
        cx.notify();
    }
}

use std::cmp::Ordering;
use std::collections::BTreeSet;

use gpui_proxy_app_service::{ProxyGroupSnapshot, ProxyNodeSnapshot};

use crate::state::NodeDelayFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxySortOrder {
    Default,
    DelayAsc,
    NameAsc,
}

impl ProxySortOrder {
    pub(crate) const ALL: [Self; 3] = [Self::Default, Self::DelayAsc, Self::NameAsc];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Default => "默认顺序",
            Self::DelayAsc => "延迟升序",
            Self::NameAsc => "名称排序",
        }
    }
}

pub(crate) fn is_timeout_node(node: &ProxyNodeSnapshot) -> bool {
    node.tested && node.delay_ms.is_none()
}

pub(crate) fn is_builtin_non_probe_node(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

/// Collects deduplicated probeable node names from a single proxy group, skipping built-in
/// blackhole targets like `REJECT`.
pub(crate) fn collect_group_probe_nodes(group: &ProxyGroupSnapshot) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(group.nodes.len());
    for node in &group.nodes {
        if is_builtin_non_probe_node(&node.name) {
            continue;
        }
        if seen.insert(node.name.clone()) {
            out.push(node.name.clone());
        }
    }
    out
}

/// Collects deduplicated probeable node names across all proxy groups so shared leaf nodes are
/// tested once instead of once per group. Leaf nodes are ordered before referenced sub-groups.
pub(crate) fn collect_all_probe_nodes(groups: &[ProxyGroupSnapshot]) -> Vec<String> {
    let group_names: BTreeSet<&str> = groups.iter().map(|g| g.name.as_str()).collect();
    let mut seen = BTreeSet::new();
    let mut leaf_nodes = Vec::new();
    let mut nested_groups = Vec::new();
    for group in groups {
        for node in &group.nodes {
            if is_builtin_non_probe_node(&node.name) {
                continue;
            }
            if !seen.insert(node.name.clone()) {
                continue;
            }
            if group_names.contains(node.name.as_str()) {
                nested_groups.push(node.name.clone());
            } else {
                leaf_nodes.push(node.name.clone());
            }
        }
    }
    leaf_nodes.extend(nested_groups);
    leaf_nodes
}

/// Finds the fastest node (lowest valid delay) in `group`, breaking ties by original list order.
pub(crate) fn fastest_available_node(group: &ProxyGroupSnapshot) -> Option<(&str, u32)> {
    let mut best: Option<(&str, u32)> = None;
    for node in &group.nodes {
        let Some(ms) = node.delay_ms else {
            continue;
        };
        if ms == 0 || is_builtin_non_probe_node(&node.name) {
            continue;
        }
        match best {
            None => best = Some((node.name.as_str(), ms)),
            Some((_, best_ms)) if ms < best_ms => best = Some((node.name.as_str(), ms)),
            _ => {}
        }
    }
    best
}

pub(crate) fn normalize_probe_url_for_compare(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    without_query.trim_end_matches('/').to_ascii_lowercase()
}

pub(crate) fn is_delay_meta_stale(meta_url: Option<&str>, active_test_url: &str) -> bool {
    let Some(tested_url) = meta_url else {
        return false;
    };
    if tested_url.trim().is_empty() || active_test_url.trim().is_empty() {
        return false;
    }
    normalize_probe_url_for_compare(tested_url) != normalize_probe_url_for_compare(active_test_url)
}

pub(crate) fn node_matches_proxy_filter(
    node: &ProxyNodeSnapshot,
    search_lower: &str,
    filter: NodeDelayFilter,
    hide_timeout: bool,
) -> bool {
    if !search_lower.is_empty()
        && !node.name.to_lowercase().contains(search_lower)
        && !node.proxy_type.to_lowercase().contains(search_lower)
    {
        return false;
    }
    if hide_timeout && is_timeout_node(node) {
        return false;
    }
    match filter {
        NodeDelayFilter::All => true,
        NodeDelayFilter::Available => node.delay_ms.is_some(),
        NodeDelayFilter::Pending => node.delay_ms.is_none(),
    }
}

/// Returns indices into `group.nodes` for nodes matching the current filter; `sort_by` is stable so
/// ties (including unknown/timeout entries in `DelayAsc`) preserve the original default order.
pub(crate) fn visible_node_indices(
    group: &ProxyGroupSnapshot,
    search_lower: &str,
    filter: NodeDelayFilter,
    hide_timeout: bool,
    sort: ProxySortOrder,
) -> Vec<usize> {
    let mut indices: Vec<usize> = group
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node_matches_proxy_filter(node, search_lower, filter, hide_timeout))
        .map(|(index, _)| index)
        .collect();
    match sort {
        ProxySortOrder::Default => {}
        ProxySortOrder::DelayAsc => {
            indices.sort_by(
                |&a, &b| match (group.nodes[a].delay_ms, group.nodes[b].delay_ms) {
                    (Some(ma), Some(mb)) => ma.cmp(&mb),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => Ordering::Equal,
                },
            );
        }
        ProxySortOrder::NameAsc => {
            indices.sort_by(|&a, &b| {
                let na = group.nodes[a].name.to_lowercase();
                let nb = group.nodes[b].name.to_lowercase();
                na.cmp(&nb)
                    .then_with(|| group.nodes[a].name.cmp(&group.nodes[b].name))
            });
        }
    }
    indices
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocateSelectedNodePlan {
    pub(crate) group_name: String,
    pub(crate) node_name: String,
    pub(crate) reveal_by_clearing_filters: bool,
}

/// Plans how to reveal the currently selected node. Prefers the selected node's group (the
/// currently viewed group if it has a selected node, otherwise the first group with a selected node
/// in snapshot order); when filters/search hide it, flags that they must be cleared to reveal it.
pub(crate) fn plan_locate_selected_node(
    groups: &[ProxyGroupSnapshot],
    current_group: Option<&str>,
    filter: NodeDelayFilter,
    hide_timeout: bool,
    search_lower: &str,
) -> Result<LocateSelectedNodePlan, &'static str> {
    let has_selected = |group: &ProxyGroupSnapshot| -> Option<usize> {
        let selected = group.selected.as_deref()?;
        if selected.is_empty() {
            return None;
        }
        group.nodes.iter().position(|node| node.name == selected)
    };

    let target = current_group
        .and_then(|name| groups.iter().find(|g| g.name == name))
        .filter(|g| has_selected(g).is_some())
        .or_else(|| groups.iter().find(|g| has_selected(g).is_some()));

    let Some(group) = target else {
        return Err("当前没有已选中的节点可定位（请先选择一个节点）");
    };
    let Some(node_index) = has_selected(group) else {
        return Err("当前没有已选中的节点可定位");
    };
    let node_name = group.nodes[node_index].name.clone();
    let visible = visible_node_indices(
        group,
        search_lower,
        filter,
        hide_timeout,
        ProxySortOrder::Default,
    );
    let visible_now = visible.contains(&node_index);

    Ok(LocateSelectedNodePlan {
        group_name: group.name.clone(),
        node_name,
        reveal_by_clearing_filters: !visible_now,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_timeout_node, plan_locate_selected_node, visible_node_indices};
    use crate::state::NodeDelayFilter;
    use gpui_proxy_app_service::{ProxyGroupSnapshot, ProxyNodeSnapshot};

    fn node(name: &str, delay_ms: Option<u32>, tested: bool) -> ProxyNodeSnapshot {
        ProxyNodeSnapshot {
            name: name.to_owned(),
            proxy_type: "Shadowsocks".to_owned(),
            delay_ms,
            tested,
        }
    }

    fn sample_group() -> ProxyGroupSnapshot {
        ProxyGroupSnapshot {
            name: "节点选择".to_owned(),
            group_type: "Selector".to_owned(),
            selected: Some("超时节点A".to_owned()),
            selection_seq: 1,
            nodes: vec![
                node("beta", Some(200), true),
                node("Alpha", Some(80), true),
                node("超时节点A", None, true),
                node("未测节点", None, false),
                node("gamma", Some(80), true),
            ],
        }
    }

    #[test]
    fn timeout_only_means_tested_without_delay() {
        assert!(is_timeout_node(&sample_group().nodes[2]));
        assert!(!is_timeout_node(&sample_group().nodes[3]));
        assert!(!is_timeout_node(&sample_group().nodes[0]));
    }

    #[test]
    fn default_sort_is_stable_original_order_and_filter_applies() {
        let group = sample_group();
        let idx = visible_node_indices(
            &group,
            "",
            NodeDelayFilter::All,
            false,
            super::ProxySortOrder::Default,
        );
        assert_eq!(idx, vec![0, 1, 2, 3, 4]);

        let hidden_timeout = visible_node_indices(
            &group,
            "",
            NodeDelayFilter::All,
            true,
            super::ProxySortOrder::Default,
        );
        assert_eq!(hidden_timeout, vec![0, 1, 3, 4]);

        let names: Vec<&str> = hidden_timeout
            .iter()
            .map(|&i| group.nodes[i].name.as_str())
            .collect();
        assert_eq!(names, vec!["beta", "Alpha", "未测节点", "gamma"]);
    }

    #[test]
    fn delay_asc_places_unknown_and_timeout_last_stably() {
        let group = sample_group();
        let idx = visible_node_indices(
            &group,
            "",
            NodeDelayFilter::All,
            false,
            super::ProxySortOrder::DelayAsc,
        );
        let names: Vec<&str> = idx.iter().map(|&i| group.nodes[i].name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Alpha", "gamma", "beta", "超时节点A", "未测节点"]
        );
    }

    #[test]
    fn name_sort_is_case_insensitive_and_stable_on_ties() {
        let group = sample_group();
        let idx = visible_node_indices(
            &group,
            "",
            NodeDelayFilter::All,
            false,
            super::ProxySortOrder::NameAsc,
        );
        let names: Vec<&str> = idx.iter().map(|&i| group.nodes[i].name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Alpha", "beta", "gamma", "未测节点", "超时节点A"]
        );
    }

    #[test]
    fn locate_plan_reports_visible_or_needs_filter_reset_or_missing_selection() {
        let group = sample_group();
        let groups = vec![group.clone()];

        let plan =
            plan_locate_selected_node(&groups, None, NodeDelayFilter::All, false, "").unwrap();
        assert_eq!(plan.group_name, "节点选择");
        assert_eq!(plan.node_name, "超时节点A");
        assert!(!plan.reveal_by_clearing_filters);

        let hidden = plan_locate_selected_node(
            &groups,
            Some("节点选择"),
            NodeDelayFilter::Available,
            true,
            "",
        )
        .unwrap();
        assert!(hidden.reveal_by_clearing_filters);

        let search_hidden =
            plan_locate_selected_node(&groups, None, NodeDelayFilter::All, false, "alpha").unwrap();
        assert!(search_hidden.reveal_by_clearing_filters);

        let mut other_group = group.clone();
        other_group.name = "自动选择".to_owned();
        other_group.selected = Some("beta".to_owned());
        let cross = plan_locate_selected_node(
            &[group, other_group],
            Some("不存在的组"),
            NodeDelayFilter::All,
            false,
            "",
        )
        .unwrap();
        assert_eq!(cross.group_name, "节点选择");

        let mut none_selected = groups.clone();
        none_selected[0].selected = None;
        assert!(
            plan_locate_selected_node(&none_selected, None, NodeDelayFilter::All, false, "")
                .is_err()
        );
    }

    #[test]
    fn collect_probe_nodes_dedups_across_groups_and_skips_reject() {
        let g1 = ProxyGroupSnapshot {
            name: "节点选择".to_owned(),
            group_type: "Selector".to_owned(),
            selected: Some("HK-01".to_owned()),
            selection_seq: 1,
            nodes: vec![
                node("自动选择", Some(90), true),
                node("HK-01", Some(50), true),
                node("JP-01", None, false),
                node("REJECT", None, false),
            ],
        };
        let g2 = ProxyGroupSnapshot {
            name: "自动选择".to_owned(),
            group_type: "URLTest".to_owned(),
            selected: Some("HK-01".to_owned()),
            selection_seq: 1,
            nodes: vec![
                node("HK-01", Some(50), true),
                node("US-01", Some(180), true),
                node("PASS", None, false),
            ],
        };
        assert_eq!(
            super::collect_group_probe_nodes(&g1),
            vec!["自动选择", "HK-01", "JP-01"]
        );
        assert_eq!(
            super::collect_all_probe_nodes(&[g1, g2]),
            vec!["HK-01", "JP-01", "US-01", "自动选择"]
        );
    }

    #[test]
    fn fastest_available_node_and_stale_target_detection() {
        let group = sample_group();
        assert_eq!(super::fastest_available_node(&group), Some(("Alpha", 80)));

        let all_timeout = ProxyGroupSnapshot {
            name: "Empty".to_owned(),
            group_type: "Selector".to_owned(),
            selected: None,
            selection_seq: 0,
            nodes: vec![node("T1", None, true), node("REJECT", Some(1), true)],
        };
        assert_eq!(super::fastest_available_node(&all_timeout), None);

        assert!(!super::is_delay_meta_stale(
            Some("https://api.openai.com/"),
            "https://API.OPENAI.COM?x=1"
        ));
        assert!(super::is_delay_meta_stale(
            Some("http://www.gstatic.com/generate_204"),
            "https://api.openai.com"
        ));
        assert!(!super::is_delay_meta_stale(None, "https://api.openai.com"));
    }
}

use gpui_proxy_app_service::MAX_MERGE_YAML_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeTemplateKind {
    AppendDirectRules,
    AppendProxyRules,
    PrependDirectRules,
    PrependAiAgentRules,
    CustomDns,
}

impl MergeTemplateKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::AppendDirectRules => "追加直连规则",
            Self::AppendProxyRules => "追加代理规则",
            Self::PrependDirectRules => "前置直连规则",
            Self::PrependAiAgentRules => "AI / Agent 分流",
            Self::CustomDns => "自定义 DNS",
        }
    }

    pub(crate) fn top_level_key(self) -> &'static str {
        match self {
            Self::AppendDirectRules | Self::AppendProxyRules => "append-rules",
            Self::PrependDirectRules | Self::PrependAiAgentRules => "prepend-rules",
            Self::CustomDns => "dns",
        }
    }
}

fn yaml_double_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub(crate) fn quick_template_block(kind: MergeTemplateKind, proxy_policy: Option<&str>) -> String {
    match kind {
        MergeTemplateKind::AppendDirectRules => concat!(
            "# GProxy 快捷模板：追加直连规则（自动插入到末尾 MATCH/FINAL 之前）\n",
            "append-rules:\n",
            "  - \"DOMAIN-SUFFIX,example.local,DIRECT\"\n",
            "  - \"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\"\n",
        )
        .to_owned(),
        MergeTemplateKind::AppendProxyRules => {
            let policy = proxy_policy.unwrap_or("GLOBAL");
            format!(
                "# GProxy 快捷模板：追加代理规则（请将 example.com 替换为实际域名）\nappend-rules:\n  - {}\n",
                yaml_double_quoted(&format!("DOMAIN-SUFFIX,example.com,{policy}"))
            )
        }
        MergeTemplateKind::PrependDirectRules => concat!(
            "# GProxy 快捷模板：前置直连规则（优先于订阅原有规则匹配）\n",
            "prepend-rules:\n",
            "  - \"DOMAIN-SUFFIX,lan,DIRECT\"\n",
            "  - \"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\"\n",
        )
        .to_owned(),
        MergeTemplateKind::PrependAiAgentRules => {
            let policy = proxy_policy.unwrap_or("GLOBAL");
            const AI_AGENT_DOMAINS: [&str; 15] = [
                "anthropic.com",
                "claude.ai",
                "claude.com",
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "generativelanguage.googleapis.com",
                "ai.google.dev",
                "aistudio.google.com",
                "gemini.google.com",
                "cursor.sh",
                "cursor.com",
                "githubcopilot.com",
                "huggingface.co",
            ];
            let mut out = String::from(
                "# GProxy 快捷模板：AI / Agent 专用分流（优先于订阅规则匹配，建议将策略改为美国/日本等可用节点组）\nprepend-rules:\n",
            );
            for domain in AI_AGENT_DOMAINS {
                out.push_str("  - ");
                out.push_str(&yaml_double_quoted(&format!(
                    "DOMAIN-SUFFIX,{domain},{policy}"
                )));
                out.push('\n');
            }
            out
        }
        MergeTemplateKind::CustomDns => concat!(
            "# GProxy 快捷模板：自定义 DNS（同名列表键会替换订阅对应列表，其他 dns 键深度合并）\n",
            "dns:\n",
            "  enable: true\n",
            "  nameserver:\n",
            "    - https://223.5.5.5/dns-query\n",
            "    - https://1.12.12.12/dns-query\n",
            "  proxy-server-nameserver:\n",
            "    - https://223.5.5.5/dns-query\n",
        )
        .to_owned(),
    }
}

pub(crate) fn has_top_level_key(text: &str, key: &str) -> bool {
    text.lines().any(|raw_line| {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.starts_with('#')
        {
            return false;
        }
        let Some(rest) = line.strip_prefix(key) else {
            return false;
        };
        let rest = rest.trim_start_matches(' ');
        let Some(tail) = rest.strip_prefix(':') else {
            return false;
        };
        tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('#')
    })
}

pub(crate) fn apply_quick_template(
    existing: &str,
    kind: MergeTemplateKind,
    proxy_policy: Option<&str>,
) -> Result<String, String> {
    if existing.len() > MAX_MERGE_YAML_BYTES {
        return Err("当前内容已超过 1 MiB（1048576 字节）上限，无法插入模板".to_owned());
    }
    let key = kind.top_level_key();
    if has_top_level_key(existing, key) {
        return Err(format!(
            "当前 YAML 已包含顶层 `{key}` 段；为避免重复键或覆盖已有配置，未插入模板，请手动在已有段内补充"
        ));
    }
    let block = quick_template_block(kind, proxy_policy);
    let separator = if existing.is_empty() || existing.ends_with("\n\n") {
        ""
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    let candidate = format!("{existing}{separator}{block}");
    if candidate.len() > MAX_MERGE_YAML_BYTES {
        return Err("插入模板后将超过 1 MiB（1048576 字节）上限，已取消插入".to_owned());
    }
    Ok(candidate)
}

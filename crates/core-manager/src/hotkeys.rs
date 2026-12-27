use serde::{Deserialize, Serialize};

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalHotkeys {
    pub toggle_system_proxy: Option<String>,
    pub cycle_proxy_mode: Option<String>,
}

impl GlobalHotkeys {
    pub fn validate(&self) -> Result<(), &'static str> {
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        for text in [&self.toggle_system_proxy, &self.cycle_proxy_mode]
            .into_iter()
            .flatten()
        {
            let pair = parse_canonical_shortcut(text)?;
            if pairs.contains(&pair) {
                return Err("两个全局快捷键不能使用相同组合");
            }
            pairs.push(pair);
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.toggle_system_proxy.is_none() && self.cycle_proxy_mode.is_none()
    }
}

fn modifier_flag(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some(MOD_CONTROL),
        "alt" => Some(MOD_ALT),
        "shift" => Some(MOD_SHIFT),
        _ => None,
    }
}

fn key_vk(name: &str) -> Option<u32> {
    let upper = name.trim().to_ascii_uppercase();
    if upper.len() == 1 && upper.as_bytes()[0].is_ascii_alphanumeric() {
        return Some(u32::from(upper.as_bytes()[0]));
    }
    if let Some(suffix) = upper.strip_prefix('F')
        && let Ok(n) = suffix.parse::<u32>()
        && (1..=24).contains(&n)
        && suffix == n.to_string()
    {
        return Some(0x70 + n - 1);
    }
    match upper.as_str() {
        "SPACE" => Some(0x20),
        "ENTER" | "RETURN" => Some(0x0D),
        "TAB" => Some(0x09),
        "ESC" | "ESCAPE" => Some(0x1B),
        "BACKSPACE" => Some(0x08),
        "INSERT" | "INS" => Some(0x2D),
        "DELETE" | "DEL" => Some(0x2E),
        "HOME" => Some(0x24),
        "END" => Some(0x23),
        "PAGEUP" => Some(0x21),
        "PAGEDOWN" => Some(0x22),
        "UP" => Some(0x26),
        "DOWN" => Some(0x28),
        "LEFT" => Some(0x25),
        "RIGHT" => Some(0x27),
        "PLUS" => Some(0xBB),
        "COMMA" => Some(0xBC),
        "MINUS" => Some(0xBD),
        "PERIOD" => Some(0xBE),
        "SLASH" => Some(0xBF),
        "SEMICOLON" => Some(0xBA),
        "BACKTICK" => Some(0xC0),
        "BRACKETLEFT" => Some(0xDB),
        "BACKSLASH" => Some(0xDC),
        "BRACKETRIGHT" => Some(0xDD),
        "QUOTE" => Some(0xDE),
        _ => None,
    }
}

fn vk_name(vk: u32) -> Option<String> {
    match vk {
        0x30..=0x39 | 0x41..=0x5A => char::from_u32(vk).map(|c| c.to_string()),
        0x70..=0x87 => Some(format!("F{}", vk - 0x70 + 1)),
        0x20 => Some("Space".to_string()),
        0x0D => Some("Enter".to_string()),
        0x09 => Some("Tab".to_string()),
        0x1B => Some("Esc".to_string()),
        0x08 => Some("Backspace".to_string()),
        0x2D => Some("Insert".to_string()),
        0x2E => Some("Delete".to_string()),
        0x24 => Some("Home".to_string()),
        0x23 => Some("End".to_string()),
        0x21 => Some("PageUp".to_string()),
        0x22 => Some("PageDown".to_string()),
        0x26 => Some("Up".to_string()),
        0x28 => Some("Down".to_string()),
        0x25 => Some("Left".to_string()),
        0x27 => Some("Right".to_string()),
        0xBB => Some("Plus".to_string()),
        0xBC => Some("Comma".to_string()),
        0xBD => Some("Minus".to_string()),
        0xBE => Some("Period".to_string()),
        0xBF => Some("Slash".to_string()),
        0xBA => Some("Semicolon".to_string()),
        0xC0 => Some("Backtick".to_string()),
        0xDB => Some("BracketLeft".to_string()),
        0xDC => Some("Backslash".to_string()),
        0xDD => Some("BracketRight".to_string()),
        0xDE => Some("Quote".to_string()),
        _ => None,
    }
}

pub fn parse_canonical_shortcut(text: &str) -> Result<(u32, u32), &'static str> {
    if text.is_empty() || text.len() > 64 || text.trim() != text {
        return Err("快捷键不能为空、超长或含首尾空白");
    }
    let mut modifiers = 0u32;
    let mut vk: Option<u32> = None;
    for part in text.split('+') {
        let token = part.trim();
        if token.is_empty() {
            return Err("快捷键格式无效");
        }
        if let Some(flag) = modifier_flag(token) {
            if modifiers & flag != 0 {
                return Err("快捷键修饰键重复");
            }
            modifiers |= flag;
        } else if vk.is_some() {
            return Err("快捷键只能包含一个主按键");
        } else {
            vk = Some(key_vk(token).ok_or("快捷键按键名称不受支持")?);
        }
    }
    let vk = vk.ok_or("快捷键缺少主按键")?;
    if modifiers & (MOD_CONTROL | MOD_ALT) == 0 {
        return Err("全局快捷键必须包含 Ctrl 或 Alt 修饰键");
    }
    if vk_name(vk).is_none() {
        return Err("快捷键按键不受支持");
    }
    if (vk == 0x2E && modifiers == (MOD_CONTROL | MOD_ALT))
        || (modifiers & MOD_ALT != 0 && matches!(vk, 0x09 | 0x73))
        || (modifiers & MOD_CONTROL != 0 && vk == 0x1B)
    {
        return Err("快捷键与系统保留组合冲突");
    }
    let mut canonical: Vec<String> = Vec::new();
    if modifiers & MOD_CONTROL != 0 {
        canonical.push("Ctrl".to_string());
    }
    if modifiers & MOD_ALT != 0 {
        canonical.push("Alt".to_string());
    }
    if modifiers & MOD_SHIFT != 0 {
        canonical.push("Shift".to_string());
    }
    canonical.push(vk_name(vk).unwrap_or_default());
    if canonical.join("+") != text {
        return Err("快捷键必须使用规范形式（如 Ctrl+Shift+P）");
    }
    Ok((modifiers, vk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_validation_matches_expected_forms() {
        assert!(parse_canonical_shortcut("Ctrl+Shift+P").is_ok());
        assert!(parse_canonical_shortcut("Ctrl+Alt+F12").is_ok());
        assert!(parse_canonical_shortcut("control+shift+p").is_err());
        assert!(parse_canonical_shortcut("Win+L").is_err());
        assert!(parse_canonical_shortcut("Alt+F4").is_err());
        assert!(parse_canonical_shortcut("Shift+F5").is_err());
        let dup = GlobalHotkeys {
            toggle_system_proxy: Some("Ctrl+P".into()),
            cycle_proxy_mode: Some("Ctrl+P".into()),
        };
        assert!(dup.validate().is_err());
    }
}

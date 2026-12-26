use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
};

#[cfg(debug_assertions)]
use std::time::Duration;
#[cfg(any(debug_assertions, test))]
use std::time::SystemTime;

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Rgba, px, rgb, rgba};
use gpui_proxy_app_service::UiEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbToken(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbaToken(pub u32);

impl RgbToken {
    pub fn to_color(self) -> Rgba {
        rgb(self.0)
    }
}

impl RgbaToken {
    pub fn to_color(self) -> Rgba {
        rgba(self.0)
    }
}

macro_rules! define_theme_colors {
    ($($field:ident => $name:literal = $default:expr),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct ThemeColors {
            $(pub $field: u32,)*
        }

        impl ThemeColors {
            pub const DEFAULT: Self = Self {
                $($field: $default,)*
            };

            fn set(&mut self, name: &str, value: u32) -> Result<(), String> {
                match name {
                    $($name => self.$field = value,)*
                    _ => return Err(format!("unknown color token: {name}")),
                }
                Ok(())
            }
        }
    };
}

define_theme_colors! {
    canvas => "canvas" = 0x070b14,
    canvas_top => "canvas_top" = 0x0b1224,
    sidebar_bg => "sidebar_bg" = 0x060a13,
    sidebar_gradient_end => "sidebar_gradient_end" = 0x09101f,
    surface => "surface" = 0x0f172a,
    surface_elevated => "surface_elevated" = 0x141f38,
    surface_subtle => "surface_subtle" = 0x0a1020,
    hover => "hover" = 0x172440,
    border => "border" = 0x1d2b47,
    border_strong => "border_strong" = 0x2b416b,
    border_subtle => "border_subtle" = 0xffffff14,
    text => "text" = 0xf1f5f9,
    muted_text => "muted_text" = 0x8fa1bd,
    dim_text => "dim_text" = 0x5c7091,
    table_text => "table_text" = 0xe5e7eb,
    primary => "primary" = 0x06b6d4,
    primary_hover => "primary_hover" = 0x22d3ee,
    primary_active => "primary_active" = 0x0891b2,
    primary_text => "primary_text" = 0x04131c,
    primary_soft => "primary_soft" = 0x0b2a3c,
    accent => "accent" = 0x10b981,
    accent_bright => "accent_bright" = 0x34d399,
    accent_soft => "accent_soft" = 0x082a23,
    accent_text => "accent_text" = 0x34d399,
    success_active => "success_active" = 0x059669,
    success_foreground => "success_foreground" = 0x041a13,
    cyan => "cyan" = 0x22d3ee,
    cyan_soft => "cyan_soft" = 0x0b2a3c,
    cyan_text => "cyan_text" = 0x38bdf8,
    cyan_border => "cyan_border" = 0x22d3ee55,
    cyan_border_soft => "cyan_border_soft" = 0x22d3ee44,
    violet => "violet" = 0x8b5cf6,
    violet_bright => "violet_bright" = 0xa78bfa,
    violet_soft => "violet_soft" = 0x1e163b,
    violet_border_soft => "violet_border_soft" = 0x8b5cf644,
    hero => "hero" = 0x0e1c36,
    hero_end => "hero_end" = 0x161436,
    hero_border => "hero_border" = 0x1f5273,
    nav_hover => "nav_hover" = 0x121e36,
    nav_active => "nav_active" = 0x0d2b3f,
    node_active_hover => "node_active_hover" = 0x10354d,
    nav_text => "nav_text" = 0xe2e8f0,
    sidebar_muted => "sidebar_muted" = 0x64748b,
    warning => "warning" = 0xfbbf24,
    warning_soft => "warning_soft" = 0x2b1e08,
    warning_hover => "warning_hover" = 0xfcd34d,
    warning_active => "warning_active" = 0xd97706,
    warning_foreground => "warning_foreground" = 0x1f1403,
    danger => "danger" = 0xfb7185,
    danger_component => "danger_component" = 0xe11d48,
    danger_soft => "danger_soft" = 0x2d0f1b,
    danger_hover => "danger_hover" = 0xf43f5e,
    danger_active => "danger_active" = 0xbe123c,
    danger_foreground => "danger_foreground" = 0xffffff,
    running_border_alt => "running_border_alt" = 0x155744,
    log_background => "log_background" = 0x050811,
    log_muted => "log_muted" = 0x64748b,
    selection => "selection" = 0x06b6d444,
    scrollbar => "scrollbar" = 0x00000000,
    scrollbar_thumb => "scrollbar_thumb" = 0x38bdf844,
    scrollbar_thumb_hover => "scrollbar_thumb_hover" = 0x38bdf888,
    overlay => "overlay" = 0x030712a8,
    overlay_banner => "overlay_banner" = 0x080e1ccc,
    glass_dark => "glass_dark" = 0x060b1688,
    white_border_soft => "white_border_soft" = 0xffffff18,
    node_gradient_start => "node_gradient_start" = 0x0c2238,
    transparent => "transparent" = 0x00000000,
    icon_shadow => "icon_shadow" = 0x000000,
    traffic_fill_primary => "traffic_fill_primary" = 0x38bdf81c,
    traffic_fill_secondary => "traffic_fill_secondary" = 0x38bdf812,
    traffic_fill_accent => "traffic_fill_accent" = 0x10b98134,
    traffic_fill_cyan => "traffic_fill_cyan" = 0x06b6d438,
    modal_backdrop => "modal_backdrop" = 0x020617b8,
}

static COLORS: RwLock<ThemeColors> = RwLock::new(ThemeColors::DEFAULT);
static BASE_COLORS: RwLock<ThemeColors> = RwLock::new(ThemeColors::DEFAULT);
static CURRENT_PRESET: RwLock<ThemePreset> = RwLock::new(ThemePreset::DeepOcean);
static PENDING_RELOAD: Mutex<Option<Result<ThemeColors, String>>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreset {
    #[default]
    DeepOcean,
    ObsidianEmerald,
    MidnightViolet,
    Daylight,
}

impl ThemePreset {
    pub const ALL: [Self; 4] = [
        Self::DeepOcean,
        Self::ObsidianEmerald,
        Self::MidnightViolet,
        Self::Daylight,
    ];

    pub const fn storage_key(self) -> &'static str {
        match self {
            Self::DeepOcean => "deep_ocean",
            Self::ObsidianEmerald => "obsidian_emerald",
            Self::MidnightViolet => "midnight_violet",
            Self::Daylight => "daylight",
        }
    }

    pub fn from_storage_key(key: &str) -> Option<Self> {
        match key {
            "deep_ocean" => Some(Self::DeepOcean),
            "obsidian_emerald" => Some(Self::ObsidianEmerald),
            "midnight_violet" => Some(Self::MidnightViolet),
            "daylight" => Some(Self::Daylight),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::DeepOcean => "深海霓虹",
            Self::ObsidianEmerald => "曜石翠影",
            Self::MidnightViolet => "星夜紫韵",
            Self::Daylight => "晴空浅色",
        }
    }

    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::DeepOcean => "默认深色",
            Self::ObsidianEmerald => "极简翠绿",
            Self::MidnightViolet => "靛紫夜景",
            Self::Daylight => "清爽浅色",
        }
    }

    pub const fn swatch(self) -> (u32, u32) {
        match self {
            Self::DeepOcean => (0x0f172a, 0x22d3ee),
            Self::ObsidianEmerald => (0x11161c, 0x10b981),
            Self::MidnightViolet => (0x161129, 0x8b5cf6),
            Self::Daylight => (0xf4f7fb, 0x0284c7),
        }
    }

    pub const fn mode(self) -> ThemeMode {
        match self {
            Self::Daylight => ThemeMode::Light,
            Self::DeepOcean | Self::ObsidianEmerald | Self::MidnightViolet => ThemeMode::Dark,
        }
    }

    pub fn colors(self) -> ThemeColors {
        match self {
            Self::DeepOcean => *BASE_COLORS.read().unwrap_or_else(|err| err.into_inner()),
            Self::ObsidianEmerald => ThemeColors {
                canvas: 0x090c10,
                canvas_top: 0x0e1319,
                sidebar_bg: 0x070a0d,
                sidebar_gradient_end: 0x0b1015,
                surface: 0x11161c,
                surface_elevated: 0x171e26,
                surface_subtle: 0x0c1015,
                hover: 0x1c252f,
                border: 0x222c37,
                border_strong: 0x31404f,
                border_subtle: 0xffffff14,
                text: 0xf1f5f9,
                muted_text: 0x94a3b8,
                dim_text: 0x64748b,
                table_text: 0xe2e8f0,
                primary: 0x10b981,
                primary_hover: 0x34d399,
                primary_active: 0x059669,
                primary_text: 0x041a13,
                primary_soft: 0x0a2920,
                accent: 0x10b981,
                accent_bright: 0x34d399,
                accent_soft: 0x0a2920,
                accent_text: 0x34d399,
                success_active: 0x059669,
                success_foreground: 0x041a13,
                cyan: 0x34d399,
                cyan_soft: 0x0a2920,
                cyan_text: 0x34d399,
                cyan_border: 0x10b98155,
                cyan_border_soft: 0x10b98144,
                violet: 0x14b8a6,
                violet_bright: 0x2dd4bf,
                violet_soft: 0x0b2a2a,
                violet_border_soft: 0x14b8a644,
                hero: 0x0e1c1a,
                hero_end: 0x101821,
                hero_border: 0x1e5346,
                nav_hover: 0x141c24,
                nav_active: 0x0d2b24,
                node_active_hover: 0x12382b,
                nav_text: 0xe2e8f0,
                sidebar_muted: 0x64748b,
                running_border_alt: 0x155744,
                log_background: 0x06080b,
                selection: 0x10b98144,
                scrollbar_thumb: 0x34d39944,
                scrollbar_thumb_hover: 0x34d39988,
                overlay_banner: 0x0b0f14cc,
                node_gradient_start: 0x0d231f,
                traffic_fill_primary: 0x34d3991c,
                traffic_fill_secondary: 0x34d39912,
                traffic_fill_accent: 0x10b98134,
                traffic_fill_cyan: 0x14b8a638,
                ..ThemeColors::DEFAULT
            },
            Self::MidnightViolet => ThemeColors {
                canvas: 0x090714,
                canvas_top: 0x110d24,
                sidebar_bg: 0x070511,
                sidebar_gradient_end: 0x0e0a1f,
                surface: 0x141026,
                surface_elevated: 0x1c1736,
                surface_subtle: 0x0e0b1c,
                hover: 0x241e45,
                border: 0x2b2350,
                border_strong: 0x3f3473,
                border_subtle: 0xffffff14,
                text: 0xf4f3ff,
                muted_text: 0xa29bc2,
                dim_text: 0x6e6691,
                table_text: 0xe7e5f7,
                primary: 0x8b5cf6,
                primary_hover: 0xa78bfa,
                primary_active: 0x7c3aed,
                primary_text: 0x0f0724,
                primary_soft: 0x211645,
                accent: 0x10b981,
                accent_bright: 0x34d399,
                accent_soft: 0x0a2924,
                accent_text: 0x34d399,
                cyan: 0xa78bfa,
                cyan_soft: 0x211645,
                cyan_text: 0xc4b5fd,
                cyan_border: 0x8b5cf660,
                cyan_border_soft: 0x8b5cf644,
                violet: 0xec4899,
                violet_bright: 0xf472b6,
                violet_soft: 0x321229,
                violet_border_soft: 0xec489944,
                hero: 0x1a1238,
                hero_end: 0x241236,
                hero_border: 0x4c3688,
                nav_hover: 0x1a1533,
                nav_active: 0x241a4a,
                node_active_hover: 0x2e215c,
                nav_text: 0xe7e5f7,
                log_background: 0x06040e,
                selection: 0x8b5cf644,
                scrollbar_thumb: 0xa78bfa44,
                scrollbar_thumb_hover: 0xa78bfa88,
                overlay_banner: 0x0c091acc,
                node_gradient_start: 0x1c143d,
                traffic_fill_primary: 0xa78bfa1e,
                traffic_fill_secondary: 0xa78bfa12,
                traffic_fill_accent: 0x10b98134,
                traffic_fill_cyan: 0x8b5cf638,
                ..ThemeColors::DEFAULT
            },
            Self::Daylight => ThemeColors {
                canvas: 0xf4f7fb,
                canvas_top: 0xeef3f9,
                sidebar_bg: 0xffffff,
                sidebar_gradient_end: 0xf8fafc,
                surface: 0xffffff,
                surface_elevated: 0xf8fafc,
                surface_subtle: 0xf1f5f9,
                hover: 0xe2e8f0,
                border: 0xdbe3ef,
                border_strong: 0xcbd5e1,
                border_subtle: 0x0f172a14,
                text: 0x0f172a,
                muted_text: 0x475569,
                dim_text: 0x64748b,
                table_text: 0x1e293b,
                primary: 0x0284c7,
                primary_hover: 0x0369a1,
                primary_active: 0x075985,
                primary_text: 0xffffff,
                primary_soft: 0xe0f2fe,
                accent: 0x059669,
                accent_bright: 0x10b981,
                accent_soft: 0xdcfce7,
                accent_text: 0x047857,
                success_active: 0x047857,
                success_foreground: 0xffffff,
                cyan: 0x0284c7,
                cyan_soft: 0xe0f2fe,
                cyan_text: 0x0369a1,
                cyan_border: 0x0284c755,
                cyan_border_soft: 0x0284c733,
                violet: 0x7c3aed,
                violet_bright: 0x6d28d9,
                violet_soft: 0xede9fe,
                violet_border_soft: 0x7c3aed33,
                hero: 0xeef6ff,
                hero_end: 0xf3f0ff,
                hero_border: 0xbae6fd,
                nav_hover: 0xf1f5f9,
                nav_active: 0xe0f2fe,
                node_active_hover: 0xd4ebfd,
                nav_text: 0x334155,
                sidebar_muted: 0x94a3b8,
                warning: 0xd97706,
                warning_soft: 0xfef3c7,
                warning_hover: 0xb45309,
                warning_active: 0x92400e,
                warning_foreground: 0xffffff,
                danger: 0xe11d48,
                danger_component: 0xe11d48,
                danger_soft: 0xffe4e6,
                danger_hover: 0xbe123c,
                danger_active: 0x9f1239,
                danger_foreground: 0xffffff,
                running_border_alt: 0x86efac,
                log_background: 0xf8fafc,
                log_muted: 0x64748b,
                selection: 0x0284c726,
                scrollbar: 0x00000000,
                scrollbar_thumb: 0x94a3b866,
                scrollbar_thumb_hover: 0x64748b99,
                overlay: 0x0f172a4d,
                overlay_banner: 0xffffffeb,
                glass_dark: 0xffffffcc,
                white_border_soft: 0x0f172a18,
                node_gradient_start: 0xf0f9ff,
                transparent: 0x00000000,
                icon_shadow: 0x000000,
                traffic_fill_primary: 0x0284c722,
                traffic_fill_secondary: 0x0284c714,
                traffic_fill_accent: 0x05966926,
                traffic_fill_cyan: 0x0284c726,
                modal_backdrop: 0x0f172a66,
            },
        }
    }
}

const DEFAULT_COLORS_JSON: &str = include_str!("../theme-colors.json");

impl TryFrom<BTreeMap<String, String>> for ThemeColors {
    type Error = String;

    fn try_from(values: BTreeMap<String, String>) -> Result<Self, Self::Error> {
        let mut colors = Self::DEFAULT;
        for (name, value) in values {
            colors.set(&name, parse_hex_color(&value)?)?;
        }
        Ok(colors)
    }
}

fn parse_hex_color(value: &str) -> Result<u32, String> {
    let value = value.trim();
    let digits = value
        .strip_prefix('#')
        .or_else(|| value.strip_prefix("0x"))
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if digits.len() != 6 && digits.len() != 8 {
        return Err(format!("color must contain 6 or 8 hex digits: {value}"));
    }
    u32::from_str_radix(digits, 16).map_err(|_| format!("invalid hex color: {value}"))
}

pub fn colors() -> ThemeColors {
    *COLORS.read().unwrap_or_else(|err| err.into_inner())
}

pub fn colors_path() -> PathBuf {
    if let Some(path) = std::env::var_os("GPUI_PROXY_THEME_PATH").filter(|value| !value.is_empty())
    {
        return PathBuf::from(path);
    }
    #[cfg(debug_assertions)]
    {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("theme-colors.json")
    }
    #[cfg(not(debug_assertions))]
    {
        std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(|parent| parent.join("theme-colors.json")))
            .unwrap_or_else(|| PathBuf::from("theme-colors.json"))
    }
}

fn parse_colors(json: &str) -> Result<ThemeColors, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|err| err.to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "theme colors must be a JSON object".to_string())?;
    let mut values = BTreeMap::new();
    for (name, value) in object {
        let color = value
            .as_str()
            .ok_or_else(|| format!("color token must be a string: {name}"))?;
        values.insert(name.clone(), color.to_string());
    }
    ThemeColors::try_from(values)
}

fn load_colors(path: &Path) -> Result<ThemeColors, String> {
    let json = fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    parse_colors(&json).map_err(|err| format!("invalid {}: {err}", path.display()))
}

pub fn load_initial_colors(path: &Path) -> ThemeColors {
    match load_colors(path) {
        Ok(colors) => colors,
        Err(err) => {
            tracing::warn!(error = %err, "failed to load theme colors; using embedded defaults");
            parse_colors(DEFAULT_COLORS_JSON).unwrap_or(ThemeColors::DEFAULT)
        }
    }
}

fn apply(colors: ThemeColors, cx: &mut App) {
    *COLORS.write().unwrap_or_else(|err| err.into_inner()) = colors;
    Theme::update(cx, move |theme| {
        theme.background = RgbToken(colors.surface_subtle).to_color().into();
        theme.foreground = RgbToken(colors.text).to_color().into();
        theme.popover = RgbToken(colors.surface_elevated).to_color().into();
        theme.popover_foreground = RgbToken(colors.text).to_color().into();
        theme.border = RgbToken(colors.border).to_color().into();
        theme.input = RgbToken(colors.border_strong).to_color().into();
        theme.ring = RgbToken(colors.cyan).to_color().into();
        theme.caret = RgbToken(colors.cyan).to_color().into();
        theme.selection = RgbaToken(colors.selection).to_color().into();

        theme.primary = RgbToken(colors.primary).to_color().into();
        theme.primary_hover = RgbToken(colors.primary_hover).to_color().into();
        theme.primary_active = RgbToken(colors.primary_active).to_color().into();
        theme.primary_foreground = RgbToken(colors.primary_text).to_color().into();

        theme.secondary = RgbToken(colors.surface_elevated).to_color().into();
        theme.secondary_hover = RgbToken(colors.hover).to_color().into();
        theme.secondary_active = RgbToken(colors.border_strong).to_color().into();
        theme.secondary_foreground = RgbToken(colors.text).to_color().into();

        theme.muted = RgbToken(colors.hover).to_color().into();
        theme.muted_foreground = RgbToken(colors.muted_text).to_color().into();

        theme.accent = RgbToken(colors.primary_soft).to_color().into();
        theme.accent_foreground = RgbToken(colors.cyan_text).to_color().into();

        theme.success = RgbToken(colors.accent).to_color().into();
        theme.success_hover = RgbToken(colors.accent_bright).to_color().into();
        theme.success_active = RgbToken(colors.success_active).to_color().into();
        theme.success_foreground = RgbToken(colors.success_foreground).to_color().into();

        theme.warning = RgbToken(colors.warning).to_color().into();
        theme.warning_hover = RgbToken(colors.warning_hover).to_color().into();
        theme.warning_active = RgbToken(colors.warning_active).to_color().into();
        theme.warning_foreground = RgbToken(colors.warning_foreground).to_color().into();

        theme.danger = RgbToken(colors.danger_component).to_color().into();
        theme.danger_hover = RgbToken(colors.danger_hover).to_color().into();
        theme.danger_active = RgbToken(colors.danger_active).to_color().into();
        theme.danger_foreground = RgbToken(colors.danger_foreground).to_color().into();

        theme.info = RgbToken(colors.primary).to_color().into();
        theme.info_hover = RgbToken(colors.primary_hover).to_color().into();
        theme.info_active = RgbToken(colors.primary_active).to_color().into();
        theme.info_foreground = RgbToken(colors.primary_text).to_color().into();

        theme.button = RgbToken(colors.surface_elevated).to_color().into();
        theme.button_foreground = RgbToken(colors.text).to_color().into();
        theme.button_hover = RgbToken(colors.hover).to_color().into();
        theme.button_active = RgbToken(colors.border_strong).to_color().into();

        theme.button_primary = RgbToken(colors.primary).to_color().into();
        theme.button_primary_hover = RgbToken(colors.primary_hover).to_color().into();
        theme.button_primary_active = RgbToken(colors.primary_active).to_color().into();
        theme.button_primary_foreground = RgbToken(colors.primary_text).to_color().into();

        theme.button_secondary = RgbToken(colors.surface_elevated).to_color().into();
        theme.button_secondary_hover = RgbToken(colors.hover).to_color().into();
        theme.button_secondary_active = RgbToken(colors.border_strong).to_color().into();
        theme.button_secondary_foreground = RgbToken(colors.text).to_color().into();

        theme.sidebar = RgbToken(colors.sidebar_bg).to_color().into();
        theme.sidebar_accent = RgbToken(colors.nav_hover).to_color().into();
        theme.sidebar_accent_foreground = RgbToken(colors.nav_text).to_color().into();
        theme.sidebar_border = RgbToken(colors.border).to_color().into();
        theme.sidebar_foreground = RgbToken(colors.nav_text).to_color().into();
        theme.sidebar_primary = RgbToken(colors.primary).to_color().into();
        theme.sidebar_primary_foreground = RgbToken(colors.primary_text).to_color().into();

        theme.title_bar = RgbToken(colors.sidebar_bg).to_color().into();
        theme.title_bar_border = RgbToken(colors.border).to_color().into();
        theme.window_border = RgbToken(colors.border_strong).to_color().into();

        theme.switch = RgbToken(colors.border_strong).to_color().into();
        theme.switch_thumb = RgbToken(colors.text).to_color().into();

        theme.scrollbar = RgbaToken(colors.scrollbar).to_color().into();
        theme.scrollbar_thumb = RgbaToken(colors.scrollbar_thumb).to_color().into();
        theme.scrollbar_thumb_hover = RgbaToken(colors.scrollbar_thumb_hover).to_color().into();

        theme.colors.list = RgbToken(colors.surface).to_color().into();
        theme.list_even = RgbToken(colors.surface_subtle).to_color().into();
        theme.list_hover = RgbToken(colors.hover).to_color().into();
        theme.list_active = RgbToken(colors.primary_soft).to_color().into();
        theme.list_active_border = RgbToken(colors.primary).to_color().into();

        theme.table = RgbToken(colors.surface).to_color().into();
        theme.table_head = RgbToken(colors.surface_subtle).to_color().into();
        theme.table_head_foreground = RgbToken(colors.muted_text).to_color().into();
        theme.table_even = RgbToken(colors.surface_subtle).to_color().into();
        theme.table_hover = RgbToken(colors.hover).to_color().into();
        theme.table_active = RgbToken(colors.primary_soft).to_color().into();
        theme.table_active_border = RgbToken(colors.primary).to_color().into();
        theme.table_row_border = RgbToken(colors.border).to_color().into();

        theme.overlay = RgbaToken(colors.overlay).to_color().into();

        theme.radius = px(10.);
        theme.radius_lg = px(14.);
        theme.shadow = true;
    });
}

pub fn configure(colors: ThemeColors, preset: ThemePreset, cx: &mut App) {
    *BASE_COLORS.write().unwrap_or_else(|err| err.into_inner()) = colors;
    *CURRENT_PRESET
        .write()
        .unwrap_or_else(|err| err.into_inner()) = preset;
    Theme::change(preset.mode(), None, cx);
    apply(preset.colors(), cx);
}

pub fn apply_preset(preset: ThemePreset, cx: &mut App) {
    *CURRENT_PRESET
        .write()
        .unwrap_or_else(|err| err.into_inner()) = preset;
    Theme::change(preset.mode(), None, cx);
    apply(preset.colors(), cx);
}

pub fn current_preset() -> ThemePreset {
    *CURRENT_PRESET.read().unwrap_or_else(|err| err.into_inner())
}

pub fn preset_path_for_root(root: &Path) -> PathBuf {
    root.join("theme-preset.json")
}

pub fn load_preset(path: &Path) -> ThemePreset {
    match fs::read_to_string(path) {
        Ok(json) => match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(value) => value
                .get("theme_preset")
                .and_then(|value| value.as_str())
                .and_then(ThemePreset::from_storage_key)
                .unwrap_or_default(),
            Err(err) => {
                tracing::warn!(error = %err, path = %path.display(), "invalid theme preset file; using default");
                ThemePreset::default()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => ThemePreset::default(),
        Err(err) => {
            tracing::warn!(error = %err, path = %path.display(), "failed to read theme preset; using default");
            ThemePreset::default()
        }
    }
}

pub fn save_preset(path: &Path, preset: ThemePreset) -> Result<(), String> {
    let json = serde_json::json!({ "theme_preset": preset.storage_key() }).to_string();
    core_manager::atomic_write::atomic_write_bytes(path, json.as_bytes())
        .map_err(|err| format!("保存主题偏好失败：{err}"))
}

fn take_pending_reload() -> Option<Result<ThemeColors, String>> {
    PENDING_RELOAD
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .take()
}

#[cfg(any(debug_assertions, test))]
fn queue_reload(path: &Path) {
    *PENDING_RELOAD.lock().unwrap_or_else(|err| err.into_inner()) = Some(load_colors(path));
}

pub fn apply_pending_reload(cx: &mut App) -> Result<bool, String> {
    let Some(result) = take_pending_reload() else {
        return Ok(false);
    };
    let colors = result?;
    *BASE_COLORS.write().unwrap_or_else(|err| err.into_inner()) = colors;
    let preset = current_preset();
    let next = preset.colors();
    if next == self::colors() {
        return Ok(false);
    }
    Theme::change(preset.mode(), None, cx);
    apply(next, cx);
    Ok(true)
}

#[cfg(debug_assertions)]
fn file_signature(path: &Path) -> Option<(SystemTime, u64)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

#[cfg(debug_assertions)]
fn watch_colors_at(path: PathBuf, events: async_channel::Sender<UiEvent>) {
    let spawned = std::thread::Builder::new()
        .name("theme-colors-watch".to_string())
        .spawn(move || {
            let mut previous = file_signature(&path);
            loop {
                if events.is_closed() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
                let current = file_signature(&path);
                if current == previous {
                    continue;
                }
                previous = current;
                std::thread::sleep(Duration::from_millis(150));
                queue_reload(&path);
                if events.send_blocking(UiEvent::ReloadTheme).is_err() {
                    break;
                }
            }
        });
    if let Err(err) = spawned {
        tracing::warn!(error = %err, "failed to spawn theme colors watcher");
    }
}

pub fn watch_colors(events: async_channel::Sender<UiEvent>) {
    #[cfg(debug_assertions)]
    watch_colors_at(colors_path(), events);
    #[cfg(not(debug_assertions))]
    {
        let _ = events;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static RELOAD_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn embedded_colors_match_defaults() {
        let colors = parse_colors(DEFAULT_COLORS_JSON).unwrap();
        assert_eq!(colors, ThemeColors::DEFAULT);
    }

    #[test]
    fn presets_expose_distinct_palettes_and_modes() {
        assert_eq!(ThemePreset::DeepOcean.mode(), ThemeMode::Dark);
        assert_eq!(ThemePreset::Daylight.mode(), ThemeMode::Light);
        assert_ne!(
            ThemePreset::Daylight.colors().node_active_hover,
            ThemeColors::DEFAULT.node_active_hover
        );
        assert_ne!(ThemePreset::Daylight.colors().node_active_hover, 0x10354d);
        assert_ne!(
            ThemePreset::DeepOcean.colors().canvas,
            ThemePreset::Daylight.colors().canvas
        );
        assert_ne!(
            ThemePreset::ObsidianEmerald.colors().primary,
            ThemePreset::MidnightViolet.colors().primary
        );
    }

    #[test]
    fn partial_colors_preserve_unspecified_defaults() {
        let colors =
            parse_colors(r##"{"primary":"#010203","selection":"0x04050607","surface":"a0b0c0"}"##)
                .unwrap();
        assert_eq!(colors.primary, 0x010203);
        assert_eq!(colors.selection, 0x04050607);
        assert_eq!(colors.surface, 0xa0b0c0);
        assert_eq!(colors.text, ThemeColors::DEFAULT.text);
    }

    #[test]
    fn invalid_colors_are_rejected() {
        assert!(parse_colors(r#"{"primary":"red"}"#).is_err());
        assert!(parse_colors(r##"{"unknown":"#000000"}"##).is_err());
        assert!(parse_colors(r#"{"primary":123}"#).is_err());
        assert!(parse_colors("[]").is_err());
    }

    #[test]
    fn background_reload_queues_parsed_colors_and_errors() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap();
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gpui-proxy-theme-{}-{unique}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("theme-colors.json");

        fs::write(&path, r##"{"primary":"#010203"}"##).unwrap();
        queue_reload(&path);
        let colors = take_pending_reload().unwrap().unwrap();
        assert_eq!(colors.primary, 0x010203);
        assert_eq!(colors.text, ThemeColors::DEFAULT.text);

        fs::write(&path, r#"{"primary":"invalid"}"#).unwrap();
        queue_reload(&path);
        assert!(take_pending_reload().unwrap().is_err());
        assert!(take_pending_reload().is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn watcher_emits_event_and_queues_changed_colors() {
        let _guard = RELOAD_TEST_LOCK.lock().unwrap();
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gpui-proxy-theme-watch-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("theme-colors.json");
        fs::write(&path, r##"{"primary":"#010203"}"##).unwrap();
        let (tx, rx) = async_channel::bounded(2);
        watch_colors_at(path.clone(), tx);

        std::thread::sleep(Duration::from_millis(700));
        fs::write(&path, r##"{"primary":"#010204"}"##).unwrap();

        let mut received = None;
        for _ in 0..60 {
            if let Ok(event) = rx.try_recv() {
                received = Some(event);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(matches!(received, Some(UiEvent::ReloadTheme)));
        let colors = take_pending_reload().unwrap().unwrap();
        assert_eq!(colors.primary, 0x010204);
        drop(rx);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dead_tokens_are_rejected_and_new_hover_token_is_accepted() {
        for dead in ["hero_badge_start", "hero_badge_end", "running_border"] {
            assert!(parse_colors(&format!(r##"{{"{dead}":"#112233"}}"##)).is_err());
        }
        let parsed = parse_colors(r##"{"node_active_hover":"#10354d"}"##).unwrap();
        assert_eq!(parsed.node_active_hover, 0x10354d);
        assert_eq!(RgbToken(parsed.primary).to_color(), rgb(parsed.primary));
        assert_eq!(
            RgbaToken(parsed.selection).to_color(),
            rgba(parsed.selection)
        );
    }

    #[test]
    fn theme_preset_persists_atomically_and_falls_back_on_invalid() {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gpui-proxy-theme-preset-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = preset_path_for_root(&dir);
        assert_eq!(load_preset(&path), ThemePreset::DeepOcean);
        save_preset(&path, ThemePreset::Daylight).unwrap();
        assert_eq!(load_preset(&path), ThemePreset::Daylight);
        assert!(fs::read_to_string(&path).unwrap().contains("daylight"));
        fs::write(&path, b"not json").unwrap();
        assert_eq!(load_preset(&path), ThemePreset::DeepOcean);
        fs::remove_dir_all(&dir).unwrap();
    }
}

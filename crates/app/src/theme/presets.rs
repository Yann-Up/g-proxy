use super::{BASE_COLORS, ThemeColors};
use gpui_kit::component::ThemeMode;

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

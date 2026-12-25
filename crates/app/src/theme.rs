use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, px, rgb, rgba};

// Core obsidian cyber-telemetry surfaces
pub const CANVAS: u32 = 0x070b14;
pub const CANVAS_TOP: u32 = 0x0b1224;
pub const SIDEBAR_BG: u32 = 0x060a13;
pub const SURFACE: u32 = 0x0f172a;
pub const SURFACE_ELEVATED: u32 = 0x141f38;
pub const SURFACE_SUBTLE: u32 = 0x0a1020;
pub const HOVER: u32 = 0x172440;
pub const BORDER: u32 = 0x1d2b47;
pub const BORDER_STRONG: u32 = 0x2b416b;

// High-contrast dark typography
pub const TEXT: u32 = 0xf1f5f9;
pub const MUTED_TEXT: u32 = 0x8fa1bd;
pub const DIM_TEXT: u32 = 0x5c7091;

// Primary neon cyan accent
pub const PRIMARY: u32 = 0x06b6d4;
pub const PRIMARY_HOVER: u32 = 0x22d3ee;
pub const PRIMARY_ACTIVE: u32 = 0x0891b2;
pub const PRIMARY_TEXT: u32 = 0x04131c;
pub const PRIMARY_SOFT: u32 = 0x0b2a3c;

// Secondary neon emerald live accent
pub const ACCENT: u32 = 0x10b981;
pub const ACCENT_BRIGHT: u32 = 0x34d399;
pub const ACCENT_SOFT: u32 = 0x082a23;
pub const ACCENT_TEXT: u32 = 0x34d399;

// Telemetry accents (Cyan & Electric Violet)
pub const CYAN: u32 = 0x22d3ee;
pub const CYAN_SOFT: u32 = 0x0b2a3c;
pub const CYAN_TEXT: u32 = 0x38bdf8;
pub const VIOLET: u32 = 0x8b5cf6;
pub const VIOLET_BRIGHT: u32 = 0xa78bfa;
pub const VIOLET_SOFT: u32 = 0x1e163b;

// Hero & Navigation surfaces
pub const HERO: u32 = 0x0e1c36;
pub const HERO_END: u32 = 0x161436;
pub const HERO_BORDER: u32 = 0x1f5273;
pub const NAV_HOVER: u32 = 0x121e36;
pub const NAV_ACTIVE: u32 = 0x0d2b3f;
pub const NAV_TEXT: u32 = 0xe2e8f0;
pub const SIDEBAR_MUTED: u32 = 0x64748b;

// Semantic alert tones (tuned for dark obsidian backgrounds)
pub const WARNING: u32 = 0xfbbf24;
pub const WARNING_SOFT: u32 = 0x2b1e08;
pub const DANGER: u32 = 0xfb7185;
pub const DANGER_SOFT: u32 = 0x2d0f1b;

// Terminal / Log console
pub const LOG_BACKGROUND: u32 = 0x050811;
pub const LOG_MUTED: u32 = 0x64748b;

pub fn configure(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |theme| {
        theme.background = rgb(SURFACE_SUBTLE).into();
        theme.foreground = rgb(TEXT).into();
        theme.popover = rgb(SURFACE_ELEVATED).into();
        theme.popover_foreground = rgb(TEXT).into();
        theme.border = rgb(BORDER).into();
        theme.input = rgb(BORDER_STRONG).into();
        theme.ring = rgb(CYAN).into();
        theme.caret = rgb(CYAN).into();
        theme.selection = rgba(0x06b6d444).into();

        theme.primary = rgb(PRIMARY).into();
        theme.primary_hover = rgb(PRIMARY_HOVER).into();
        theme.primary_active = rgb(PRIMARY_ACTIVE).into();
        theme.primary_foreground = rgb(PRIMARY_TEXT).into();

        theme.secondary = rgb(SURFACE_ELEVATED).into();
        theme.secondary_hover = rgb(HOVER).into();
        theme.secondary_active = rgb(BORDER_STRONG).into();
        theme.secondary_foreground = rgb(TEXT).into();

        theme.muted = rgb(HOVER).into();
        theme.muted_foreground = rgb(MUTED_TEXT).into();

        theme.accent = rgb(PRIMARY_SOFT).into();
        theme.accent_foreground = rgb(CYAN_TEXT).into();

        theme.success = rgb(ACCENT).into();
        theme.success_hover = rgb(ACCENT_BRIGHT).into();
        theme.success_active = rgb(0x059669).into();
        theme.success_foreground = rgb(0x041a13).into();

        theme.warning = rgb(WARNING).into();
        theme.warning_hover = rgb(0xfcd34d).into();
        theme.warning_active = rgb(0xd97706).into();
        theme.warning_foreground = rgb(0x1f1403).into();

        theme.danger = rgb(0xe11d48).into();
        theme.danger_hover = rgb(0xf43f5e).into();
        theme.danger_active = rgb(0xbe123c).into();
        theme.danger_foreground = rgb(0xffffff).into();

        theme.info = rgb(PRIMARY).into();
        theme.info_hover = rgb(PRIMARY_HOVER).into();
        theme.info_active = rgb(PRIMARY_ACTIVE).into();
        theme.info_foreground = rgb(PRIMARY_TEXT).into();

        theme.button = rgb(SURFACE_ELEVATED).into();
        theme.button_foreground = rgb(TEXT).into();
        theme.button_hover = rgb(HOVER).into();
        theme.button_active = rgb(BORDER_STRONG).into();

        theme.button_primary = rgb(PRIMARY).into();
        theme.button_primary_hover = rgb(PRIMARY_HOVER).into();
        theme.button_primary_active = rgb(PRIMARY_ACTIVE).into();
        theme.button_primary_foreground = rgb(PRIMARY_TEXT).into();

        theme.button_secondary = rgb(SURFACE_ELEVATED).into();
        theme.button_secondary_hover = rgb(HOVER).into();
        theme.button_secondary_active = rgb(BORDER_STRONG).into();
        theme.button_secondary_foreground = rgb(TEXT).into();

        theme.sidebar = rgb(SIDEBAR_BG).into();
        theme.sidebar_accent = rgb(NAV_HOVER).into();
        theme.sidebar_accent_foreground = rgb(NAV_TEXT).into();
        theme.sidebar_border = rgb(BORDER).into();
        theme.sidebar_foreground = rgb(NAV_TEXT).into();
        theme.sidebar_primary = rgb(PRIMARY).into();
        theme.sidebar_primary_foreground = rgb(PRIMARY_TEXT).into();

        theme.title_bar = rgb(SIDEBAR_BG).into();
        theme.title_bar_border = rgb(BORDER).into();
        theme.window_border = rgb(BORDER_STRONG).into();

        theme.switch = rgb(BORDER_STRONG).into();
        theme.switch_thumb = rgb(TEXT).into();

        theme.scrollbar = rgba(0x00000000).into();
        theme.scrollbar_thumb = rgba(0x38bdf844).into();
        theme.scrollbar_thumb_hover = rgba(0x38bdf888).into();

        theme.colors.list = rgb(SURFACE).into();
        theme.list_even = rgb(SURFACE_SUBTLE).into();
        theme.list_hover = rgb(HOVER).into();
        theme.list_active = rgb(PRIMARY_SOFT).into();
        theme.list_active_border = rgb(PRIMARY).into();

        theme.table = rgb(SURFACE).into();
        theme.table_head = rgb(SURFACE_SUBTLE).into();
        theme.table_head_foreground = rgb(MUTED_TEXT).into();
        theme.table_even = rgb(SURFACE_SUBTLE).into();
        theme.table_hover = rgb(HOVER).into();
        theme.table_active = rgb(PRIMARY_SOFT).into();
        theme.table_active_border = rgb(PRIMARY).into();
        theme.table_row_border = rgb(BORDER).into();

        theme.overlay = rgba(0x030712a8).into();

        theme.radius = px(10.);
        theme.radius_lg = px(14.);
        theme.shadow = true;
    });
}

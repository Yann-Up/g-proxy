use super::*;
use gpui_kit::component::ThemeMode;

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

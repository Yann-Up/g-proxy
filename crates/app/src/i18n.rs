use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};

use core_manager::atomic_write::atomic_write_bytes;
use serde_json::{Value, json};

const LANGUAGE_FILE_NAME: &str = "ui-language.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum UiLanguage {
    #[default]
    ZhCn,
    EnUs,
}

impl UiLanguage {
    pub(crate) const ALL: [Self; 2] = [Self::ZhCn, Self::EnUs];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::EnUs => "English",
        }
    }

    pub(crate) const fn storage_key(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-cn",
            Self::EnUs => "en-us",
        }
    }

    pub(crate) fn from_storage_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "zh-cn" => Some(Self::ZhCn),
            "en-us" => Some(Self::EnUs),
            _ => None,
        }
    }

    pub(crate) const fn to_u8(self) -> u8 {
        match self {
            Self::ZhCn => 0,
            Self::EnUs => 1,
        }
    }

    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::EnUs,
            _ => Self::ZhCn,
        }
    }
}

static CURRENT_LANGUAGE: AtomicU8 = AtomicU8::new(0);

pub(crate) fn current_language() -> UiLanguage {
    UiLanguage::from_u8(CURRENT_LANGUAGE.load(Ordering::Relaxed))
}

pub(crate) fn set_language(lang: UiLanguage) {
    CURRENT_LANGUAGE.store(lang.to_u8(), Ordering::Relaxed);
}

pub(crate) fn tr(zh: &'static str, en: &'static str) -> &'static str {
    match current_language() {
        UiLanguage::ZhCn => zh,
        UiLanguage::EnUs => en,
    }
}

pub(crate) fn language_path_for_root(root: &Path) -> PathBuf {
    root.join(LANGUAGE_FILE_NAME)
}

pub(crate) fn load_language(path: &Path) -> UiLanguage {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|doc| {
            doc.get("language")
                .and_then(Value::as_str)
                .and_then(UiLanguage::from_storage_key)
        })
        .unwrap_or_default()
}

pub(crate) fn save_language(path: &Path, language: UiLanguage) -> Result<(), String> {
    let payload = json!({ "language": language.storage_key() });
    let bytes =
        serde_json::to_vec_pretty(&payload).map_err(|_| "序列化界面语言配置失败".to_owned())?;
    atomic_write_bytes(path, &bytes).map_err(|_| "保存界面语言配置失败".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RestoreLang(UiLanguage);
    impl Drop for RestoreLang {
        fn drop(&mut self) {
            set_language(self.0);
        }
    }

    #[test]
    fn language_persists_atomically_and_falls_back_to_zh_cn() {
        let _guard = RestoreLang(current_language());
        let dir = std::env::temp_dir().join(format!(
            "gproxy-i18n-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = language_path_for_root(&dir);
        assert_eq!(load_language(&path), UiLanguage::ZhCn);

        save_language(&path, UiLanguage::EnUs).unwrap();
        assert_eq!(load_language(&path), UiLanguage::EnUs);

        std::fs::write(&path, b"{invalid-json").unwrap();
        assert_eq!(load_language(&path), UiLanguage::ZhCn);

        set_language(UiLanguage::EnUs);
        assert_eq!(tr("设置", "Settings"), "Settings");
        set_language(UiLanguage::ZhCn);
        assert_eq!(tr("设置", "Settings"), "设置");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

use super::SysproxyRecoveryState;

const UI_STATE_VERSION: u64 = 1;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct SysproxyStateStore {
    path: PathBuf,
}

impl SysproxyStateStore {
    pub fn under_home(app_home: impl AsRef<Path>) -> Self {
        Self {
            path: app_home.as_ref().join("ui-state.json"),
        }
    }

    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(".bak");
        PathBuf::from(name)
    }

    pub fn load(&self) -> Result<SysproxyRecoveryState> {
        Ok(self.load_with_origin()?.0)
    }

    pub fn load_with_origin(&self) -> Result<(SysproxyRecoveryState, bool)> {
        let main_bytes = read_optional(&self.path)?;
        let main_state = main_bytes
            .as_deref()
            .and_then(|bytes| parse_sysproxy_state(bytes).ok());

        if let Some(state) = main_state {
            return Ok((state, false));
        }

        let backup_bytes = read_optional(&self.backup_path())?;
        if let Some(bytes) = backup_bytes.as_deref()
            && let Ok(state) = parse_sysproxy_state(bytes)
        {
            return Ok((state, true));
        }

        if main_bytes.is_some() {
            bail!(
                "ui-state.json and its .bak backup have no valid system proxy state; preserving files for manual repair"
            );
        }
        Ok((SysproxyRecoveryState::default(), false))
    }

    pub fn save(&self, state: &SysproxyRecoveryState) -> Result<()> {
        let main_bytes = read_optional(&self.path)?;
        let main_map = main_bytes
            .as_deref()
            .and_then(|bytes| parse_map(bytes).ok());

        if main_bytes.is_some() && main_map.is_none() {
            let bak_map = read_optional(&self.backup_path())?
                .as_deref()
                .and_then(|bytes| parse_map(bytes).ok());
            if bak_map.is_none() {
                bail!(
                    "existing ui-state.json is corrupt and no valid .bak exists; refusing to overwrite it"
                );
            }
        }

        let backup_map = if main_map.is_none() {
            read_optional(&self.backup_path())?
                .as_deref()
                .and_then(|bytes| parse_map(bytes).ok())
        } else {
            None
        };

        let mut map: Map<String, Value> = main_map.or(backup_map).unwrap_or_default();
        map.entry("version")
            .or_insert_with(|| Value::from(UI_STATE_VERSION));

        let encoded = serde_json::to_value(state).context("failed to serialize sysproxy state")?;
        if let Value::Object(fields) = encoded {
            for (key, value) in fields {
                if key == "sysproxy_archived_backup" && value.is_null() {
                    continue;
                }
                map.insert(key, value);
            }
        } else {
            bail!("sysproxy recovery state did not serialize to an object");
        }

        let mut json_bytes = serde_json::to_vec_pretty(&Value::Object(map))
            .context("failed to encode ui-state.json")?;
        json_bytes.push(b'\n');

        fs::create_dir_all(self.parent_dir())
            .context("failed to create directory for ui-state.json")?;

        if let Some(valid_previous) = main_bytes
            .as_deref()
            .filter(|bytes| parse_sysproxy_state(bytes).is_ok())
        {
            write_atomic_file(&self.backup_path(), valid_previous)
                .context("failed to atomically write ui-state.json.bak")?;
        }

        write_atomic_file(&self.path, &json_bytes)
            .context("failed to atomically replace ui-state.json")
    }

    fn parent_dir(&self) -> &Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn parse_map(bytes: &[u8]) -> Result<Map<String, Value>> {
    match serde_json::from_slice::<Value>(bytes)? {
        Value::Object(map) => Ok(map),
        _ => bail!("ui-state.json root must be a JSON object"),
    }
}

fn parse_sysproxy_state(bytes: &[u8]) -> Result<SysproxyRecoveryState> {
    serde_json::from_value(Value::Object(parse_map(bytes)?))
        .context("invalid sysproxy fields in ui-state.json")
}

pub(crate) fn write_atomic_file(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).context("failed to create atomic-write parent directory")?;

    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());

    for _ in 0..32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err).context("failed to create temporary state file"),
        };

        let write_result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(err).context("failed to flush temporary state file");
        }

        if let Err(err) = replace_file(&temp_path, target) {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        return Ok(());
    }
    bail!("failed to allocate unique temporary state file name")
}

fn replace_file(temp_path: &Path, target: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let wide = |p: &Path| -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let from = wide(temp_path);
    let to = wide(target);
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr().cast(),
            to.as_ptr().cast(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("MoveFileExW failed replacing state file");
    }
    Ok(())
}

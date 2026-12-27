use crate::command::{CommandKind, ProxyMode};
use crate::error::AppErrorKind;
use crate::event::AppNotification;
use crate::host_switch::{HostKind, HostSwitchRecord, tun_enabled_setting, tun_stack_setting};
use crate::redact::{redact_text, url_display};
use core_api::{ConnectionInfo, RuleInfo};
use core_manager::settings::AppSettings;
use core_manager::supervisor::{CoreState, CoreStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use subscription::UserInfo;
use subscription::profile::{ProfileEntry, ProfileKind};

mod connections_rules;
mod core_profiles;
mod platform;
mod providers;
mod streams;

pub use connections_rules::*;
pub use core_profiles::*;
pub use platform::*;
pub use providers::*;
pub use streams::*;

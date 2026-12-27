use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BusyOp {
    RecoverStartup,
    Core,
    Sysproxy,
    AddSubscription,
    Profile { id: String, kind: ProfileActionKind },
    Mode,
    GroupDelay(String),
    Settings,
    ResourceCheck,
    GeoUpdate,
    BackupTransfer,
    GlobalHotkeys,
    FetchConnections,
    FetchRules,
    FetchProviders,
    ProviderRefresh(String),
    ProviderHealthcheck(String),
    RefreshAllProxyProviders,
    RefreshAllRuleProviders,
    HealthcheckAllProxyProviders,
    ImportLinks,
    ImportLocalYaml,
    DiagnosticExport,
    EditProfile(String),
    ProfileAutoUpdate(String),
    ProfileInterval(String),
    AutoLaunch,
    DeepLinkRegistration,
    CustomCore,
    RequestUrlImport,
    TunSwitch,
    TunStack,
    ServiceReconnect,
    ServiceRefresh,
    Elevation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProfileActionKind {
    Activate,
    Refresh,
    Delete,
}

#[derive(Default)]
pub(crate) struct BusyTracker {
    pub(crate) ops: BTreeSet<BusyOp>,
}

pub mod permission {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Permission {
        ViewNetworkDevices,
        ManageZeekRules,
        ManagePacketCapture,
        ManageIncidents,
        ViewMobileAlerts,
        ManageSignedRules,
        ManageLicense,
        ManageEntitlements,
    }
}

use std::time::Duration;

use crate::scanner::Device;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    Discovery,
    Analysis,
}

impl ScanPhase {
    pub fn label(self) -> &'static str {
        match self {
            ScanPhase::Discovery => "Descubriendo",
            ScanPhase::Analysis => "Analizando",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Phase { phase: ScanPhase, total: usize },
    Progress { done: usize },
    DeviceFound(Device),
    DeviceUpdated(Device),
    Finished { elapsed: Duration },
}
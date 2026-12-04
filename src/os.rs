#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsType {
    Windows,
    Linux,
    MacOS,
    IOS,
    Android,
    Embedded,
    Unknown,
}

impl OsType {
    pub fn label(&self) -> &'static str {
        match self {
            OsType::Windows => "Windows",
            OsType::Linux => "Linux",
            OsType::MacOS => "macOS",
            OsType::IOS => "iOS",
            OsType::Android => "Android",
            OsType::Embedded => "Embedded",
            OsType::Unknown => "Desconocido",
        }
    }
}
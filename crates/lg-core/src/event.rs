use crate::ids::{EventId, HostId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Fs,
    Usb,
    Network,
    Ui,
    Clipboard,
    Print,
}

impl Channel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Channel::Fs => "fs",
            Channel::Usb => "usb",
            Channel::Network => "network",
            Channel::Ui => "ui",
            Channel::Clipboard => "clipboard",
            Channel::Print => "print",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Open,
    Read,
    Write,
    Copy,
    Delete,
    Rename,
    Download,
    Upload,
    Print,
    Paste,
    Connect,
    Exec,
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Subject {
    pub uid: u32,
    pub user: Option<String>,
    pub pid: u32,
    pub tgid: u32,
    pub exe: Option<String>,
    pub exe_hash: Option<String>,
    pub cgroup: Option<String>,
    pub session: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Object {
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub device: Option<String>,
    pub mime: Option<String>,
    pub size: Option<u64>,
    pub object_hash: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentRef {
    pub path: Option<String>,
    pub inline_text: Option<String>,
    pub mime: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Context {
    pub parent_pid: Option<u32>,
    pub session: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub process_class: Option<String>,
    pub tags: Vec<String>,
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub ts_millis: u64,
    pub schema_version: u16,
    pub host: HostId,
    pub subject: Subject,
    pub object: Object,
    pub operation: Operation,
    pub channel: Channel,
    pub content: ContentRef,
    pub context: Context,
}

impl Event {
    pub fn new(
        id: EventId,
        host: HostId,
        channel: Channel,
        operation: Operation,
        object: Object,
    ) -> Self {
        Self {
            id,
            ts_millis: now_millis(),
            schema_version: crate::SCHEMA_VERSION,
            host,
            subject: Subject::default(),
            object,
            operation,
            channel,
            content: ContentRef::default(),
            context: Context::default(),
        }
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

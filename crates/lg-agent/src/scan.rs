use lg_core::{
    Channel, Collector, ContentRef, CoreError, CoreResult, Event, EventId, HostId, Object,
    Operation, Subject,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub struct FileSystemCollector {
    pub root: PathBuf,
    pub host: HostId,
}

impl FileSystemCollector {
    pub fn new(root: PathBuf, host: HostId) -> Self {
        Self { root, host }
    }

    fn event_for(&self, path: &Path) -> Event {
        let path_str = path.to_string_lossy().to_string();
        let meta = fs::metadata(path).ok();
        let mime = guess_mime(path);
        let mut event = Event::new(
            EventId::from(event_id_for(&path_str)),
            self.host.clone(),
            Channel::Fs,
            Operation::Read,
            Object {
                path: Some(path_str.clone()),
                inode: None,
                device: None,
                mime: mime.clone(),
                size: meta.as_ref().map(|m| m.len()),
                object_hash: None,
            },
        );
        event.subject = local_subject();
        event.content = ContentRef {
            path: Some(path_str),
            inline_text: None,
            mime,
            truncated: false,
        };
        event
    }
}

impl Collector for FileSystemCollector {
    fn name(&self) -> Channel {
        Channel::Fs
    }

    fn collect(&self) -> CoreResult<Vec<Event>> {
        let mut files = Vec::new();
        walk(&self.root, &mut files)?;
        files.sort();
        Ok(files.iter().map(|path| self.event_for(path)).collect())
    }
}

fn walk(path: &Path, out: &mut Vec<PathBuf>) -> CoreResult<()> {
    let meta = fs::symlink_metadata(path).map_err(CoreError::Io)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(CoreError::Io)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for entry in entries {
            walk(&entry, out)?;
        }
    } else if meta.is_file() {
        out.push(path.to_path_buf());
    }
    Ok(())
}

fn event_id_for(path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lg:fs-event:v1:");
    hasher.update(path.as_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("fs-{}", &hex[..16])
}

fn guess_mime(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?.to_lowercase();
    if name == ".env" || name == ".git-credentials" || name == ".npmrc" || name == ".pypirc" {
        return Some("text/plain".to_string());
    }
    let ext = path.extension()?.to_str()?.to_lowercase();
    let mime = match ext.as_str() {
        "json" => "application/json",
        "xml" => "application/xml",
        "csv" => "text/csv",
        "md" => "text/markdown",
        "txt" | "log" | "ini" | "conf" | "cfg" | "yaml" | "yml" | "env" | "pem" | "key"
        | "sql" | "toml" | "properties" | "rs" | "py" | "js" | "ts" | "go" | "sh" | "bat" => {
            "text/plain"
        }
        _ => return None,
    };
    Some(mime.to_string())
}

fn local_subject() -> Subject {
    let uid = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|content| {
            content
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u32>().ok())
        })
        .unwrap_or(0);
    let pid = std::process::id();
    Subject {
        uid,
        user: std::env::var("USER").ok(),
        pid,
        tgid: pid,
        exe: std::env::current_exe()
            .ok()
            .map(|path| path.to_string_lossy().to_string()),
        ..Default::default()
    }
}

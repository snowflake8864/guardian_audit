use lg_core::{ContentRef, CoreError, CoreResult, ExtractedContent, Extractor};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "log", "out", "csv", "json", "xml", "md", "ini", "conf", "cfg", "yaml", "yml", "env",
    "pem", "key", "sql", "toml", "properties", "rs", "py", "js", "ts", "go", "sh", "bat",
];

const TEXT_DOTFILES: &[&str] = &[".env", ".git-credentials", ".npmrc", ".pypirc"];

pub struct TextFileExtractor {
    pub max_bytes: u64,
}

impl TextFileExtractor {
    pub fn new(max_bytes: u64) -> Self {
        Self { max_bytes }
    }
}

impl Extractor for TextFileExtractor {
    fn supports(&self, content: &ContentRef) -> bool {
        if content.inline_text.is_some() {
            return true;
        }
        if let Some(mime) = content.mime.as_deref() {
            if mime.starts_with("text/")
                || mime == "application/json"
                || mime == "application/xml"
            {
                return true;
            }
        }
        let path = match content.path.as_deref() {
            Some(path) => path,
            None => return false,
        };
        let path = Path::new(path);
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if TEXT_DOTFILES.contains(&name.to_lowercase().as_str()) {
                return true;
            }
        }
        if let Some(ext) = path.extension().and_then(|ext| ext.to_str()) {
            return TEXT_EXTENSIONS.contains(&ext.to_lowercase().as_str());
        }
        false
    }

    fn extract(&self, content: &ContentRef) -> CoreResult<ExtractedContent> {
        if let Some(text) = &content.inline_text {
            let hash = sha256_hex(text.as_bytes());
            return Ok(ExtractedContent {
                text: text.clone(),
                mime: content.mime.clone(),
                truncated: content.truncated,
                content_hash: Some(hash),
            });
        }

        let path = content
            .path
            .as_deref()
            .ok_or_else(|| CoreError::Extraction("content has neither path nor inline_text".into()))?;
        let file = File::open(path)
            .map_err(|error| CoreError::Extraction(format!("open {}: {}", path, error)))?;
        let meta_len = file.metadata().ok().map(|meta| meta.len());

        let mut bytes = Vec::new();
        file.take(self.max_bytes)
            .read_to_end(&mut bytes)
            .map_err(|error| CoreError::Extraction(format!("read {}: {}", path, error)))?;

        let truncated = meta_len.map(|len| len > self.max_bytes).unwrap_or(false);
        let content_hash = sha256_hex(&bytes);
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
        };

        Ok(ExtractedContent {
            text,
            mime: content.mime.clone(),
            truncated,
            content_hash: Some(content_hash),
        })
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(path: &str) -> ContentRef {
        ContentRef {
            path: Some(path.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn supports_text_extensions_including_out() {
        assert!(TextFileExtractor::new(1024).supports(&content("/tmp/aa.txt")));
        assert!(TextFileExtractor::new(1024).supports(&content("/tmp/aa.out")));
        assert!(TextFileExtractor::new(1024).supports(&content("/home/a/.env")));
        assert!(TextFileExtractor::new(1024).supports(&content("/tmp/aa.TXT")));
        assert!(!TextFileExtractor::new(1024).supports(&content("/tmp/aa.bin")));
    }

    #[test]
    fn supports_inline_text_and_text_mime() {
        let inline = ContentRef {
            inline_text: Some("hello".to_string()),
            ..Default::default()
        };
        assert!(TextFileExtractor::new(1024).supports(&inline));

        let mime = ContentRef {
            mime: Some("text/plain".to_string()),
            ..Default::default()
        };
        assert!(TextFileExtractor::new(1024).supports(&mime));
    }
}

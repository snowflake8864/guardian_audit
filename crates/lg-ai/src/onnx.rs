//! Local ONNX text classifier backed by pure-Rust `tract-onnx`.
//!
//! The model is configurable: any BERT/WordPiece-style sequence
//! classification ONNX model with `input_ids` (optional
//! `attention_mask` / `token_type_ids`) and a `[batch, num_labels]` logits
//! output can be used. Labels are ordered to match the model output.

use lg_core::{
    ContentClassifier, CoreError, CoreResult, Detection, Event, Evidence, ExtractedContent, Hash,
    ModelInfo, SensitivityLabel,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tract_onnx::prelude::*;

#[derive(Debug, Clone)]
pub struct OnnxClassifierConfig {
    pub model_id: String,
    pub version: String,
    pub model_path: PathBuf,
    pub vocab_path: PathBuf,
    /// Output labels in model output-index order.
    pub labels: Vec<String>,
    /// Labels treated as benign/ignored (case-insensitive).
    pub ignore_labels: Vec<String>,
    pub max_seq_len: usize,
    pub confidence_threshold: f32,
    pub lowercase: bool,
}

impl OnnxClassifierConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.model_id.trim().is_empty() {
            return Err("model_id must not be empty".to_string());
        }
        if self.version.trim().is_empty() {
            return Err("version must not be empty".to_string());
        }
        if self.model_path.as_os_str().is_empty() {
            return Err("model_path must not be empty".to_string());
        }
        if self.vocab_path.as_os_str().is_empty() {
            return Err("vocab_path must not be empty".to_string());
        }
        if self.labels.is_empty() {
            return Err("labels must not be empty".to_string());
        }
        if self.labels.iter().any(|label| label.trim().is_empty()) {
            return Err("labels must not contain empty entries".to_string());
        }
        let mut seen = HashSet::new();
        for label in &self.labels {
            let key = label.trim().to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(format!("duplicate label: {}", label));
            }
        }
        if self.labels.iter().all(|label| Self::is_ignored_label(label, &self.ignore_labels)) {
            return Err("at least one label must not be ignored".to_string());
        }
        if self.max_seq_len < 2 {
            return Err("max_seq_len must be >= 2 (CLS + SEP)".to_string());
        }
        if !self.confidence_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.confidence_threshold)
        {
            return Err("confidence_threshold must be within 0..=1".to_string());
        }
        Ok(())
    }

    fn is_ignored_label(label: &str, ignore_labels: &[String]) -> bool {
        let trimmed = label.trim();
        ignore_labels
            .iter()
            .any(|ignored| trimmed.eq_ignore_ascii_case(ignored.trim()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenizedInput {
    pub input_ids: Vec<i64>,
    pub attention_mask: Vec<i64>,
    pub token_type_ids: Vec<i64>,
}

#[derive(Debug, Clone)]
pub struct WordPieceTokenizer {
    vocab: HashMap<String, i64>,
    cls_id: i64,
    sep_id: i64,
    pad_id: i64,
    unk_id: i64,
    max_seq_len: usize,
    lowercase: bool,
}

impl WordPieceTokenizer {
    pub fn from_vocab_file(path: &Path, max_seq_len: usize, lowercase: bool) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| format!("read vocab {}: {}", path.display(), error))?;
        let mut vocab = HashMap::new();
        for (index, line) in raw.lines().enumerate() {
            let token = line.trim_end_matches('\r');
            let id = index as i64;
            vocab.entry(token.to_string()).or_insert(id);
        }
        if vocab.is_empty() {
            return Err(format!("vocab {} is empty", path.display()));
        }
        let find = |names: &[&str]| -> Result<i64, String> {
            for name in names {
                if let Some(&id) = vocab.get(*name) {
                    return Ok(id);
                }
            }
            Err(format!(
                "vocab {} is missing required special token {}",
                path.display(),
                names.join(" / ")
            ))
        };
        let cls_id = find(&["[CLS]", "<s>"])?;
        let sep_id = find(&["[SEP]", "</s>"])?;
        let unk_id = find(&["[UNK]", "<unk>"])?;
        let pad_id = vocab
            .get("[PAD]")
            .or_else(|| vocab.get("<pad>"))
            .copied()
            .unwrap_or(0);
        Ok(Self {
            vocab,
            cls_id,
            sep_id,
            pad_id,
            unk_id,
            max_seq_len,
            lowercase,
        })
    }

    pub fn encode(&self, text: &str) -> TokenizedInput {
        let mut token_ids = Vec::new();
        for token in basic_tokens(text, self.lowercase) {
            token_ids.extend(self.wordpiece_ids(&token));
        }
        let payload_capacity = self.max_seq_len - 2;
        if token_ids.len() > payload_capacity {
            token_ids.truncate(payload_capacity);
        }

        let mut input_ids = Vec::with_capacity(self.max_seq_len);
        input_ids.push(self.cls_id);
        input_ids.extend(token_ids);
        input_ids.push(self.sep_id);

        let mut attention_mask = vec![1i64; input_ids.len()];
        while input_ids.len() < self.max_seq_len {
            input_ids.push(self.pad_id);
            attention_mask.push(0);
        }
        let token_type_ids = vec![0i64; self.max_seq_len];
        TokenizedInput {
            input_ids,
            attention_mask,
            token_type_ids,
        }
    }

    fn wordpiece_ids(&self, token: &str) -> Vec<i64> {
        let chars: Vec<char> = token.chars().collect();
        let mut ids = Vec::new();
        let mut start = 0usize;
        while start < chars.len() {
            let mut end = chars.len();
            let mut found: Option<(i64, usize)> = None;
            while start < end {
                let piece: String = if start == 0 {
                    chars[start..end].iter().collect()
                } else {
                    let mut piece = String::from("##");
                    piece.extend(chars[start..end].iter());
                    piece
                };
                if let Some(&id) = self.vocab.get(&piece) {
                    found = Some((id, end));
                    break;
                }
                end -= 1;
            }
            match found {
                Some((id, next)) => {
                    ids.push(id);
                    start = next;
                }
                None => return vec![self.unk_id],
            }
        }
        ids
    }
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2EBEF
    )
}

fn basic_tokens(text: &str, lowercase: bool) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, tokens: &mut Vec<String>| {
        if !current.is_empty() {
            tokens.push(std::mem::take(current));
        }
    };

    for raw in text.chars() {
        let lowered: Vec<char> = if lowercase {
            raw.to_lowercase().collect()
        } else {
            vec![raw]
        };
        for ch in lowered {
            if ch.is_whitespace() {
                flush(&mut current, &mut tokens);
            } else if is_cjk(ch) || !ch.is_alphanumeric() {
                flush(&mut current, &mut tokens);
                tokens.push(ch.to_string());
            } else {
                current.push(ch);
            }
        }
    }
    flush(&mut current, &mut tokens);
    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InputKind {
    InputIds,
    AttentionMask,
    TokenTypeIds,
}

pub struct OnnxClassifier {
    info: ModelInfo,
    tokenizer: WordPieceTokenizer,
    labels: Vec<String>,
    ignore_labels: Vec<String>,
    confidence_threshold: f32,
    input_kinds: Vec<InputKind>,
    max_seq_len: usize,
    runnable: Mutex<Arc<TypedRunnableModel>>,
}

impl OnnxClassifier {
    pub fn load(config: OnnxClassifierConfig) -> Result<Self, String> {
        config.validate()?;
        if !config.model_path.is_file() {
            return Err(format!(
                "ONNX model file not found: {}",
                config.model_path.display()
            ));
        }
        if !config.vocab_path.is_file() {
            return Err(format!(
                "vocab file not found: {}",
                config.vocab_path.display()
            ));
        }
        let checksum = sha256_file(&config.model_path)?;
        let tokenizer =
            WordPieceTokenizer::from_vocab_file(&config.vocab_path, config.max_seq_len, config.lowercase)?;

        let mut model = tract_onnx::onnx()
            .model_for_path(&config.model_path)
            .map_err(|error| format!("load ONNX model {}: {}", config.model_path.display(), error))?;

        let input_names: Vec<String> = {
            let outlets = model
                .input_outlets()
                .map_err(|error| format!("read model inputs: {}", error))?;
            outlets
                .iter()
                .map(|outlet| model.node(outlet.node).name.clone())
                .collect()
        };
        let mut input_kinds = Vec::with_capacity(input_names.len());
        let mut seen_kinds = HashSet::new();
        for (index, name) in input_names.iter().enumerate() {
            let kind = match name.as_str() {
                "input_ids" => InputKind::InputIds,
                "attention_mask" => InputKind::AttentionMask,
                "token_type_ids" => InputKind::TokenTypeIds,
                other => {
                    return Err(format!(
                        "unsupported ONNX model input '{}'; supported inputs are input_ids, attention_mask, token_type_ids",
                        other
                    ))
                }
            };
            if !seen_kinds.insert(kind) {
                return Err(format!("duplicate ONNX model input '{}'", name));
            }
            let fact = InferenceFact::dt_shape(
                DatumType::I64,
                tvec![1usize, config.max_seq_len],
            );
            model = model
                .with_input_fact(index, fact)
                .map_err(|error| format!("set input fact for '{}': {}", name, error))?;
            input_kinds.push(kind);
        }
        if !seen_kinds.contains(&InputKind::InputIds) {
            return Err(format!(
                "ONNX model must have an 'input_ids' input (found {:?})",
                input_names
            ));
        }

        let runnable = model
            .into_optimized()
            .map_err(|error| format!("optimize ONNX model: {}", error))?
            .into_runnable()
            .map_err(|error| format!("build runnable ONNX model: {}", error))?;

        Ok(Self {
            info: ModelInfo {
                model_id: config.model_id,
                version: config.version,
                quantization: None,
                checksum: Some(checksum),
            },
            tokenizer,
            labels: config.labels,
            ignore_labels: config.ignore_labels,
            confidence_threshold: config.confidence_threshold,
            input_kinds,
            max_seq_len: config.max_seq_len,
            runnable: Mutex::new(runnable),
        })
    }
}

impl ContentClassifier for OnnxClassifier {
    fn model_info(&self) -> ModelInfo {
        self.info.clone()
    }

    fn classify(&self, _event: &Event, content: &ExtractedContent) -> CoreResult<Vec<Detection>> {
        let encoded = self.tokenizer.encode(&content.text);
        let shape = [1usize, self.max_seq_len];
        let mut inputs: TVec<TValue> = tvec!();
        for kind in &self.input_kinds {
            let data = match kind {
                InputKind::InputIds => &encoded.input_ids,
                InputKind::AttentionMask => &encoded.attention_mask,
                InputKind::TokenTypeIds => &encoded.token_type_ids,
            };
            let tensor = Tensor::from_shape(&shape, data)
                .map_err(|error| CoreError::Analysis(format!("onnx input tensor: {}", error)))?;
            inputs.push(tensor.into());
        }

        let outputs = {
            let runnable = self
                .runnable
                .lock()
                .map_err(|_| CoreError::Analysis("onnx classifier lock poisoned".to_string()))?
                .clone();
            runnable
                .run(inputs)
                .map_err(|error| CoreError::Analysis(format!("onnx inference: {}", error)))?
        };

        let output = outputs
            .first()
            .ok_or_else(|| CoreError::Analysis("onnx model returned no outputs".to_string()))?;
        let logits = extract_logits(output)?;
        if logits.len() != self.labels.len() {
            return Err(CoreError::Analysis(format!(
                "onnx model output has {} values but {} labels are configured",
                logits.len(),
                self.labels.len()
            )));
        }
        let probabilities = softmax(&logits);
        let fingerprint = content_fingerprint(content);
        let model_version = self.info.version_tag();

        let mut detections = Vec::new();
        for (index, label) in self.labels.iter().enumerate() {
            let probability = probabilities[index];
            if probability < self.confidence_threshold {
                continue;
            }
            if OnnxClassifierConfig::is_ignored_label(label, &self.ignore_labels) {
                continue;
            }
            let class_name = label.trim();
            detections.push(Detection {
                data_types: vec![class_name.into()],
                label: SensitivityLabel::Confidential,
                confidence: probability,
                masked_value: "<model>".to_string(),
                fingerprint: Hash::from(fingerprint.clone()),
                evidence: vec![Evidence {
                    rule_id: format!("onnx:{}", class_name.to_ascii_lowercase()),
                    detail: format!("label={} probability={:.4}", class_name, probability),
                    span: None,
                    model_version: Some(model_version.clone()),
                }],
            });
        }
        Ok(detections)
    }
}

fn extract_logits(output: &TValue) -> CoreResult<Vec<f32>> {
    if let Ok(view) = output.to_plain_array_view::<f32>() {
        return Ok(view.iter().copied().collect());
    }
    if let Ok(view) = output.to_plain_array_view::<f64>() {
        return Ok(view.iter().map(|value| *value as f32).collect());
    }
    Err(CoreError::Analysis(format!(
        "onnx output is not f32/f64: {:?}",
        output.datum_type()
    )))
}

fn softmax(logits: &[f32]) -> Vec<f32> {
    let max = logits
        .iter()
        .copied()
        .fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f32> = logits.iter().map(|value| (value - max).exp()).collect();
    let sum: f32 = exps.iter().sum();
    if sum > 0.0 && sum.is_finite() {
        exps.into_iter().map(|value| value / sum).collect()
    } else {
        vec![0.0; logits.len()]
    }
}

fn content_fingerprint(content: &ExtractedContent) -> String {
    if let Some(hash) = &content.content_hash {
        return hash.clone();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"leakguard:onnx:content:v1:");
    hasher.update(content.text.as_bytes());
    hex::encode(hasher.finalize())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|error| format!("open {}: {}", path.display(), error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("read {}: {}", path.display(), error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lg_core::{Channel, ContentRef, EventId, HostId, Object, Operation};

    fn fixture_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
    }

    fn fixture_config() -> OnnxClassifierConfig {
        OnnxClassifierConfig {
            model_id: "tiny-onnx".to_string(),
            version: "1".to_string(),
            model_path: fixture_dir().join("tiny_classifier.onnx"),
            vocab_path: fixture_dir().join("vocab.txt"),
            labels: vec!["BENIGN".to_string(), "SECRET_DATA".to_string()],
            ignore_labels: vec!["benign".to_string()],
            max_seq_len: 8,
            confidence_threshold: 0.6,
            lowercase: true,
        }
    }

    fn sample_event() -> Event {
        let mut event = Event::new(
            EventId::from("evt-1"),
            HostId::from("host-a"),
            Channel::Network,
            Operation::Upload,
            Object::default(),
        );
        event.content = ContentRef {
            inline_text: Some("hello secret world".to_string()),
            ..Default::default()
        };
        event
    }

    fn sample_content(text: &str) -> ExtractedContent {
        ExtractedContent {
            text: text.to_string(),
            mime: Some("text/plain".to_string()),
            truncated: false,
            content_hash: Some("content-hash".to_string()),
        }
    }

    #[test]
    fn loads_real_onnx_model_and_classifies_secret_text() {
        let classifier = OnnxClassifier::load(fixture_config()).unwrap();
        let info = classifier.model_info();
        assert_eq!(info.model_id, "tiny-onnx");
        assert_eq!(info.version_tag(), "tiny-onnx:v1");
        assert!(info.checksum.as_deref().unwrap_or("").len() == 64);

        let hits = classifier
            .classify(&sample_event(), &sample_content("hello secret world"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].data_types[0].as_str(), "SECRET_DATA");
        assert!(hits[0].confidence >= 0.6);
        assert_eq!(hits[0].masked_value, "<model>");
        assert_eq!(hits[0].fingerprint.as_str(), "content-hash");
        assert_eq!(hits[0].evidence[0].rule_id, "onnx:secret_data");
        assert_eq!(
            hits[0].evidence[0].model_version.as_deref(),
            Some("tiny-onnx:v1")
        );
    }

    #[test]
    fn benign_text_produces_no_hits() {
        let classifier = OnnxClassifier::load(fixture_config()).unwrap();
        let hits = classifier
            .classify(&sample_event(), &sample_content("hello world"))
            .unwrap();
        assert!(hits.is_empty(), "unexpected hits: {:?}", hits);
    }

    #[test]
    fn unknown_text_is_handled_by_tokenizer() {
        let classifier = OnnxClassifier::load(fixture_config()).unwrap();
        let hits = classifier
            .classify(&sample_event(), &sample_content("unlistedword !!!"))
            .unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn rejects_invalid_configs() {
        let mut config = fixture_config();
        config.labels.clear();
        assert!(config.validate().unwrap_err().contains("labels"));

        let mut config = fixture_config();
        config.confidence_threshold = f32::NAN;
        assert!(config.validate().unwrap_err().contains("confidence_threshold"));

        let mut config = fixture_config();
        config.ignore_labels = vec!["BENIGN".to_string(), "SECRET_DATA".to_string()];
        assert!(config.validate().unwrap_err().contains("ignored"));

        let mut config = fixture_config();
        config.max_seq_len = 1;
        assert!(config.validate().unwrap_err().contains("max_seq_len"));
    }

    #[test]
    fn missing_files_fail_to_load() {
        let mut config = fixture_config();
        config.model_path = PathBuf::from("/nonexistent/model.onnx");
        let error = OnnxClassifier::load(config).err().expect("missing model must fail");
        assert!(error.contains("not found"));
    }

    #[test]
    fn wordpiece_tokenizer_truncates_and_masks_padding() {
        let config = fixture_config();
        let tokenizer = WordPieceTokenizer::from_vocab_file(
            &config.vocab_path,
            config.max_seq_len,
            config.lowercase,
        )
        .unwrap();
        let encoded = tokenizer.encode("hello secret world secret");
        assert_eq!(encoded.input_ids.len(), 8);
        assert_eq!(encoded.input_ids[0], 2); // [CLS]
        assert_eq!(encoded.input_ids[1], 4); // hello
        assert_eq!(encoded.input_ids[2], 5); // secret
        assert_eq!(encoded.input_ids[3], 6); // world
        assert_eq!(encoded.input_ids[4], 5); // secret
        assert_eq!(encoded.input_ids[5], 3); // [SEP]
        assert_eq!(encoded.input_ids[6], 0); // [PAD]
        assert_eq!(encoded.attention_mask, vec![1, 1, 1, 1, 1, 1, 0, 0]);
    }
}

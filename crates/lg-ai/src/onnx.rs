//! Local ONNX text classifier backed by pure-Rust `tract-onnx`.
//!
//! Supports BERT/WordPiece-style ONNX models with `input_ids` (optional
//! `attention_mask` / `token_type_ids`) and either:
//! - sequence classification output `[batch, num_labels]`, or
//! - token classification output `[batch, seq, num_labels]` (BIO/BIOES tags).
//! Labels are ordered to match the model output.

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
    id_to_token: HashMap<i64, String>,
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
        let mut id_to_token = HashMap::new();
        for (token, id) in &vocab {
            id_to_token.entry(*id).or_insert_with(|| token.clone());
        }
        Ok(Self {
            vocab,
            id_to_token,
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

    /// Token piece texts aligned to input positions; empty for CLS/SEP/PAD.
    pub fn token_pieces(&self, ids: &[i64], attention_mask: &[i64]) -> Vec<String> {
        ids.iter()
            .zip(attention_mask.iter())
            .map(|(&id, &mask)| {
                if mask == 0 || id == self.cls_id || id == self.sep_id || id == self.pad_id {
                    String::new()
                } else {
                    self.id_to_token.get(&id).cloned().unwrap_or_default()
                }
            })
            .collect()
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
            .map_err(|error| format!("load ONNX model {}: {:?}", config.model_path.display(), error))?;

        // Many HF exports mix symbolic dims (batch/seq) with hard-coded 1/seq
        // dimensions. Bind common symbol names to the concrete shape we feed.
        let mut subs: HashMap<tract_onnx::prelude::Symbol, tract_onnx::prelude::TDim> = HashMap::new();
        for (name, value) in [
            ("batch", 1i64),
            ("batch_size", 1i64),
            ("seq", config.max_seq_len as i64),
            ("seq_len", config.max_seq_len as i64),
            ("sequence", config.max_seq_len as i64),
            ("sequence_length", config.max_seq_len as i64),
        ] {
            subs.insert(model.sym(name), tract_onnx::prelude::TDim::Val(value));
        }
        model
            .set_symbols(&subs)
            .map_err(|error| format!("bind ONNX shape symbols: {:?}", error))?;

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
            // Keep the model's declared input facts (symbolic batch/seq) and
            // feed concrete [1, max_seq_len] tensors at runtime. Forcing a
            // closed concrete fact here breaks some exported graphs whose
            // internal Shape/Gather nodes still carry the original symbols.
            let _ = index;
            let _ = &mut model;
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
            .map_err(|error| format!("optimize ONNX model: {:?}", error))?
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
        let (logits, shape) = extract_logits(output)?;
        let model_version = self.info.version_tag();

        // Token classification output: [1, seq_len, num_labels].
        if shape.len() == 3 {
            let seq_len = shape[1];
            let num_labels = shape[2];
            if num_labels != self.labels.len() {
                return Err(CoreError::Analysis(format!(
                    "onnx token classifier output has {} labels but {} labels are configured",
                    num_labels,
                    self.labels.len()
                )));
            }
            let total = seq_len.saturating_mul(num_labels);
            if logits.len() < total || total == 0 {
                return Err(CoreError::Analysis(format!(
                    "onnx token classifier output shape {:?} does not match {} values",
                    shape,
                    logits.len()
                )));
            }
            return Ok(self.decode_token_logits(
                &encoded,
                &logits[..total],
                seq_len,
                num_labels,
                &model_version,
            ));
        }

        // Sequence classification output: [1, num_labels] (or flat logits).
        if logits.len() != self.labels.len() {
            return Err(CoreError::Analysis(format!(
                "onnx model output has {} values but {} labels are configured",
                logits.len(),
                self.labels.len()
            )));
        }
        let probabilities = softmax(&logits);
        let fingerprint = content_fingerprint(content);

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

struct SpanAcc {
    base: String,
    raw_label: String,
    prob_sum: f32,
    count: u32,
    text: String,
}

impl OnnxClassifier {
    fn decode_token_logits(
        &self,
        encoded: &TokenizedInput,
        logits: &[f32],
        seq_len: usize,
        num_labels: usize,
        model_version: &str,
    ) -> Vec<Detection> {
        let pieces = self
            .tokenizer
            .token_pieces(&encoded.input_ids, &encoded.attention_mask);
        let positions = seq_len.min(pieces.len());
        let mut detections = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut current: Option<SpanAcc> = None;

        for pos in 0..positions {
            let start = pos * num_labels;
            let probs = softmax(&logits[start..start + num_labels]);
            let mut best_idx = 0usize;
            let mut best_prob = 0.0f32;
            for (idx, prob) in probs.iter().copied().enumerate() {
                if prob > best_prob {
                    best_prob = prob;
                    best_idx = idx;
                }
            }
            let piece = pieces[pos].as_str();
            if piece.is_empty() {
                flush_span(&mut current, &mut detections, &mut seen, model_version);
                continue;
            }
            let raw_label = self.labels[best_idx].trim();
            let ignored = best_prob < self.confidence_threshold
                || raw_label.eq_ignore_ascii_case("O")
                || OnnxClassifierConfig::is_ignored_label(raw_label, &self.ignore_labels);
            if ignored {
                flush_span(&mut current, &mut detections, &mut seen, model_version);
                continue;
            }
            let (prefix, base) = parse_entity_tag(raw_label);
            if base.is_empty() {
                flush_span(&mut current, &mut detections, &mut seen, model_version);
                continue;
            }
            let prefix_upper = prefix.to_ascii_uppercase();
            let same_base = current
                .as_ref()
                .map(|span| span.base.eq_ignore_ascii_case(base))
                .unwrap_or(false);
            let continues = same_base && matches!(prefix_upper.as_str(), "I" | "E" | "");
            if !continues {
                flush_span(&mut current, &mut detections, &mut seen, model_version);
                current = Some(SpanAcc {
                    base: base.to_string(),
                    raw_label: raw_label.to_string(),
                    prob_sum: best_prob,
                    count: 1,
                    text: String::new(),
                });
            } else if let Some(span) = current.as_mut() {
                span.prob_sum += best_prob;
                span.count += 1;
                span.raw_label = raw_label.to_string();
            }
            if let Some(span) = current.as_mut() {
                append_piece(&mut span.text, piece);
            }
            if matches!(prefix_upper.as_str(), "E" | "S") {
                flush_span(&mut current, &mut detections, &mut seen, model_version);
            }
        }
        flush_span(&mut current, &mut detections, &mut seen, model_version);
        detections
    }
}

fn parse_entity_tag(label: &str) -> (&str, &str) {
    if let Some((prefix, base)) = label.split_once('-') {
        if prefix.len() == 1 && prefix.chars().all(|c| c.is_ascii_alphabetic()) {
            return (prefix, base);
        }
    }
    ("", label)
}

fn append_piece(text: &mut String, piece: &str) {
    if let Some(stripped) = piece.strip_prefix("##") {
        text.push_str(stripped);
        return;
    }
    if let Some(stripped) = piece.strip_prefix('▁') {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(stripped);
        return;
    }
    if let Some(prev) = text.chars().last() {
        if prev.is_ascii_alphanumeric()
            && piece
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric())
                .unwrap_or(false)
        {
            text.push(' ');
        }
    }
    text.push_str(piece);
}

fn normalize_entity_class(base: &str) -> String {
    let upper = base
        .trim()
        .replace([' ', '-'], "_")
        .to_ascii_uppercase();
    match upper.as_str() {
        "CREDIT_CARD" | "CREDIT_DEBIT_CARD" | "BANK_CARD" => "BANK_CARD".to_string(),
        "EMAIL_ADDRESS" | "EMAIL" => "EMAIL".to_string(),
        "PHONE_NUMBER" | "PHONE" => "PHONE_NUMBER".to_string(),
        _ => upper,
    }
}

fn mask_span(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        return "*".repeat(chars.len().max(1));
    }
    let mut out = "*".repeat(chars.len() - 4);
    out.extend(&chars[chars.len() - 4..]);
    out
}

fn span_fingerprint(class_name: &str, text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"leakguard:onnx:span:v1:");
    hasher.update(class_name.as_bytes());
    hasher.update(b":");
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

fn flush_span(
    current: &mut Option<SpanAcc>,
    detections: &mut Vec<Detection>,
    seen: &mut HashSet<(String, String)>,
    model_version: &str,
) {
    let Some(span) = current.take() else {
        return;
    };
    if span.count == 0 {
        return;
    }
    let text = span.text.trim();
    let class_name = normalize_entity_class(&span.base);
    let fingerprint = span_fingerprint(&class_name, text);
    if !seen.insert((class_name.clone(), fingerprint.clone())) {
        return;
    }
    let confidence = (span.prob_sum / span.count as f32).clamp(0.0, 1.0);
    detections.push(Detection {
        data_types: vec![class_name.clone().into()],
        label: SensitivityLabel::Confidential,
        confidence,
        masked_value: if text.is_empty() {
            "<model>".to_string()
        } else {
            mask_span(text)
        },
        fingerprint: Hash::from(fingerprint),
        evidence: vec![Evidence {
            rule_id: format!("onnx:{}", class_name.to_ascii_lowercase()),
            detail: format!(
                "label={} probability={:.4} tokens={}",
                span.raw_label, confidence, span.count
            ),
            span: None,
            model_version: Some(model_version.to_string()),
        }],
    });
}

fn extract_logits(output: &TValue) -> CoreResult<(Vec<f32>, Vec<usize>)> {
    if let Ok(view) = output.to_plain_array_view::<f32>() {
        let shape = view.shape().to_vec();
        return Ok((view.iter().copied().collect(), shape));
    }
    if let Ok(view) = output.to_plain_array_view::<f64>() {
        let shape = view.shape().to_vec();
        return Ok((view.iter().map(|value| *value as f32).collect(), shape));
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

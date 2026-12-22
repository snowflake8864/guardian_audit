//! Run a local ONNX classifier (sequence or token classification) on text.
//!
//! Example:
//!   cargo run -p lg-ai --example classify_onnx -- \
//!     --model /opt/osec/models/hf/bert-small-pii-detection/onnx/model_int8.onnx \
//!     --vocab /opt/osec/models/hf/bert-small-pii-detection/vocab.txt \
//!     --labels /opt/osec/models/hf/bert-small-pii-detection/labels.txt \
//!     --text "Contact alice@example.com"

use lg_ai::{OnnxClassifier, OnnxClassifierConfig};
use lg_core::{
    Channel, ContentClassifier, Event, EventId, ExtractedContent, HostId, Object, Operation,
};
use std::path::PathBuf;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let mut model = None;
    let mut vocab = None;
    let mut labels_file = None;
    let mut text = String::new();
    let mut max_seq_len = 256usize;
    let mut threshold = 0.5f32;
    let mut lowercase = true;
    let mut ignore = vec!["O".to_string(), "BENIGN".to_string()];
    let mut i = 1;
    while i < args.len() {
        let take = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing value for {}", args[*i - 1]))
        };
        match args[i].as_str() {
            "--model" => model = Some(PathBuf::from(take(&mut i)?)),
            "--vocab" => vocab = Some(PathBuf::from(take(&mut i)?)),
            "--labels" => labels_file = Some(PathBuf::from(take(&mut i)?)),
            "--text" => text = take(&mut i)?,
            "--max-seq-len" => max_seq_len = take(&mut i)?.parse().map_err(|e| format!("max-seq-len: {e}"))?,
            "--threshold" => threshold = take(&mut i)?.parse().map_err(|e| format!("threshold: {e}"))?,
            "--no-lowercase" => lowercase = false,
            "--ignore" => ignore = take(&mut i)?.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    let labels = std::fs::read_to_string(labels_file.ok_or("missing --labels")?)
        .map_err(|e| format!("read labels: {e}"))?
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    let config = OnnxClassifierConfig {
        model_id: "hf-onnx".to_string(),
        version: "1".to_string(),
        model_path: model.ok_or("missing --model")?,
        vocab_path: vocab.ok_or("missing --vocab")?,
        labels,
        ignore_labels: ignore,
        max_seq_len,
        confidence_threshold: threshold,
        lowercase,
    };
    let classifier = OnnxClassifier::load(config)?;
    let info = classifier.model_info();
    println!("model={} version={} checksum={:?}", info.model_id, info.version, info.checksum);
    let event = Event::new(
        EventId::from("cli-1"),
        HostId::from("local"),
        Channel::Fs,
        Operation::Read,
        Object::default(),
    );
    let content = ExtractedContent {
        text,
        mime: Some("text/plain".to_string()),
        truncated: false,
        content_hash: Some("cli-content-hash".to_string()),
    };
    let hits = classifier.classify(&event, &content).map_err(|e| e.to_string())?;
    for hit in &hits {
        println!(
            "DETECT class={} confidence={:.4} masked={} rule={} detail={}",
            hit.data_types.first().map(|c| c.as_str()).unwrap_or("?"),
            hit.confidence,
            hit.masked_value,
            hit.evidence.first().map(|e| e.rule_id.as_str()).unwrap_or("-"),
            hit.evidence.first().map(|e| e.detail.as_str()).unwrap_or("-"),
        );
    }
    println!("total={}", hits.len());
    Ok(())
}

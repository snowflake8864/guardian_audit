# 已下载的 Hugging Face ONNX 模型

目录：`/opt/osec/models/hf/`（模型文件不提交到 git，仅本机部署）。

| 目录 | 来源 | 模型文件 | 大小 | 标签 | 适配/验证 |
|---|---|---|---:|---|---|
| `bert-small-pii-detection/` | `onnx-community/bert-small-pii-detection-ONNX` | `onnx/model_int8.onnx` | 28.7MB | 49 (BIO) | ✅ 已实测：EMAIL 0.99 / PHONE_NUMBER 0.91 / PERSON 0.995 |
| `openmed-clinical-pii-33m/` | `OpenMed/OpenMed-PII-ClinicalE5-Small-33M-v1-onnx-android` | `model_int8.onnx` | 69.6MB | 106 (BIO) | ✅ 已实测：FIRST_NAME / LAST_NAME / EMAIL / PHONE_NUMBER / SSN |
| `privyscope-en/` | `zafrem/privyscope-en` | `model.int8.onnx` | 65.5MB | 33 (BIOES) | ✅ 已实测：EMAIL 0.95 / PHONE_NUMBER 0.94 |
| `privyscope-zh-hans/` | `zafrem/privyscope-zh-hans` | `model.int8.onnx` | 102.2MB | 33 (BIOES) | ⚠️ 可加载，能识别人名 PER，但对邮箱/手机等实体输出弱，暂不推荐作为主力 |

每个模型目录包含：`vocab.txt`（由 tokenizer.json 的 WordPiece 词表导出）、`labels.txt`（输出顺序标签）、原始 `tokenizer.json` / `config.json` / 模型卡等。

## 当前启用（net_info.ini [DLP]）

```ini
CLASSIFIER_ENABLED=1
CLASSIFIER_TRIGGER=suspicious_egress
MODEL_PATH=/opt/osec/models/hf/bert-small-pii-detection/onnx/model_int8.onnx
VOCAB_PATH=/opt/osec/models/hf/bert-small-pii-detection/vocab.txt
LABELS=
LABELS_FILE=/opt/osec/models/hf/bert-small-pii-detection/labels.txt
MODEL_ID=bert-small-pii-detection
MODEL_VERSION=1
MAX_SEQ_LEN=128
CONFIDENCE_THRESHOLD=0.5
LOWERCASE=1
```

切换其他模型时只需替换 `MODEL_PATH`、`VOCAB_PATH`、`LABELS_FILE` 和 `MODEL_ID`；token-classification 模型标签列表必须保持模型 id2label 顺序。

## 支持范围

当前 `lg-ai::OnnxClassifier` 支持：
- 输入：`input_ids`（必需）、`attention_mask`、`token_type_ids`（可选，int64）；
- 输出：
  - 序列分类 `[1, num_labels]`；
  - token 分类 `[1, seq_len, num_labels]`，自动按 BIO/BIOES 合并 span（O 标签忽略，`BENS` 前缀解析）；
- 分词：WordPiece `vocab.txt`（BERT 风格，支持中文单字、标点、`##` 子词）。

暂不支持：BPE/SentencePiece（`tokenizer.json` 含 BPE/SentencePiece 的模型）以及需要 CRF/Viterbi 转移矩阵解码的模型。

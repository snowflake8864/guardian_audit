//! DPI pattern/rule text parser for eBPF backend.
//!
//! The driver backend writes comma-separated key=value patterns and rules to
//! `/proc/osec/dpi/` files.  The eBPF backend must parse the same text strings
//! and translate them into entries in the `dir_policies` BPF hash map.
//!
//! ## Pattern format (one per line, comma-separated key=value)
//!
//! ```text
//! name=ProtectDir_0,type=2,key=/etc/important,depth=15,case_offset=1
//! name=exiportInfo_0,key=.docx,offset=-5
//! ```
//!
//! Keys: `name`, `key`, `type`, `depth`, `offset`, `case_offset`, `pkt_len`,
//!       `isnot_extend`
//!
//! ## Rule format (one per line, comma-separated key=value)
//!
//! ```text
//! target=ProtectDir_0,pattern=ProtectDir_0,rule_idx=0,protect_rw=31,type=2
//! target=exiportInfo_0,pattern=exiportInfo_0,action=3,type=1
//! ```
//!
//! Keys: `target`, `pattern`, `action`, `type`, `protect_rw`, `rule_idx`,
//!       `TPNC`, `level`
//!
//! ## Rule type mapping
//!
//! | type | meaning          | eBPF action |
//! |------|------------------|-------------|
//! | 0    | global trust dir | ALLOW       |
//! | 1    | extortion        | DENY        |
//! | 2    | tamper           | DENY        |
//! | 3    | self-protection  | DENY        |

use std::collections::{HashMap, HashSet};

use super::types::{DirKey, DirPolicy};
use super::OP_CREATE;
use super::OP_DELETE;
use super::OP_READ;
use super::OP_RENAME;
use super::OP_WRITE;

// ── Parsed intermediate representations ──

/// A single parsed pattern line.
#[derive(Debug, Clone, Default)]
pub struct ParsedPattern {
    pub name: String,
    /// Directory path (starts with `/`) or suffix pattern (starts with `.`)
    pub key: String,
    /// 0=global trust, 1=extortion, 2=tamper, 3=self-protection
    pub pattern_type: u8,
    /// Offset for suffix patterns (negative), e.g. `-5` for `.docx`
    pub offset: Option<i32>,
    /// Depth for prefix patterns (length of path string)
    pub depth: Option<usize>,
    /// `case_offset=1` means case-insensitive
    pub case_offset: bool,
    /// `pkt_len=-1` means any length
    pub pkt_len: Option<i32>,
    /// `isnot_extend=1` means NOT recursive (the opposite of what you'd think)
    pub is_not_extend: bool,
}

/// A single parsed rule line.
#[derive(Debug, Clone, Default)]
pub struct ParsedRule {
    /// Alias target (not directly used by eBPF)
    pub target: String,
    /// Pattern name(s) this rule references, chained by `>`
    pub pattern_refs: Vec<String>,
    /// 1=allow, 2=exclude, 3=include (deny)
    pub action: u8,
    /// 0=global-trust, 1=extortion, 2=tamper, 3=self-protection
    pub rule_type: u8,
    /// protect_rw bitmask (type 2 only): 0=inherit, else bit0=read, bit1=write,
    /// bit2=delete, bit3=rename, bit4=create
    pub protect_rw: u8,
    /// Rule index for linking include/exclude suffix rules
    pub rule_idx: Option<String>,
    /// Trusted process number (references true_process_rt by index)
    pub tpnc: Option<String>,
    /// Log level (for type=2 white rules)
    pub level: Option<u8>,
}

/// A fully resolved dir_policies entry ready to write to the BPF map.
#[derive(Debug, Clone)]
pub struct ResolvedDirPolicy {
    pub key: DirKey,
    /// 策略配置的目录路径（用于 is_extend/recursive 时在用户态预展开子目录）
    pub path: String,
    pub policy: DirPolicy,
}

/// 全局信任目录（type=0 / TDir_rule）解析结果。
#[derive(Debug, Clone)]
pub struct ResolvedTrustedDir {
    pub key: DirKey,
    pub path: String,
    /// 1=信任整个子树（is_extend=1），0=只信任直接位于该目录的对象
    pub whole_dir: u8,
}

// ── Parsing helpers ──

/// Parse a single comma-separated "key=value" pattern line.
pub fn parse_pattern_line(line: &str) -> Option<ParsedPattern> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    let mut p = ParsedPattern::default();
    for kv in line.split(',') {
        let kv = kv.trim();
        if let Some((k, v)) = kv.split_once('=') {
            let v = v.trim();
            match k.trim() {
                "name" => p.name = v.to_string(),
                "key" => p.key = v.to_string(),
                "type" => p.pattern_type = v.parse().unwrap_or(0),
                "offset" => p.offset = v.parse().ok(),
                "depth" => p.depth = v.parse().ok(),
                "pkt_len" => p.pkt_len = v.parse().ok(),
                "case_offset" => p.case_offset = v == "1",
                "isnot_extend" => p.is_not_extend = v == "1",
                _ => {}
            }
        }
    }

    if p.name.is_empty() {
        return None;
    }
    Some(p)
}

/// Parse a single comma-separated "key=value" rule line.
pub fn parse_rule_line(line: &str) -> Option<ParsedRule> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    let mut r = ParsedRule::default();
    for kv in line.split(',') {
        let kv = kv.trim();
        if let Some((k, v)) = kv.split_once('=') {
            let v = v.trim();
            match k.trim() {
                "target" => r.target = v.to_string(),
                "pattern" => {
                    // pattern can be chained: "ProtectDir_0>protectIncFileExe_0_0"
                    r.pattern_refs = v.split('>').map(|s| s.trim().to_string()).collect();
                }
                "action" => r.action = v.parse().unwrap_or(0),
                "type" => r.rule_type = v.parse().unwrap_or(0),
                "protect_rw" => r.protect_rw = v.parse().unwrap_or(0),
                "rule_idx" => r.rule_idx = Some(v.to_string()),
                "TPNC" => r.tpnc = Some(v.to_string()),
                "level" => r.level = v.parse().ok(),
                _ => {}
            }
        }
    }

    if r.pattern_refs.is_empty() {
        return None;
    }
    Some(r)
}

/// Parse a multi-line pattern string into a list of ParsedPattern.
pub fn parse_patterns(text: &str) -> Vec<ParsedPattern> {
    text.lines().filter_map(parse_pattern_line).collect()
}

/// Parse a multi-line rule string into a list of ParsedRule.
pub fn parse_rules(text: &str) -> Vec<ParsedRule> {
    text.lines().filter_map(parse_rule_line).collect()
}

/// Match patterns to their rules and produce `ResolvedDirPolicy` entries.
///
/// The matching logic:
/// 1. Build a `name → ParsedPattern` index.
/// 2. Process ALL rules: both standalone (`pattern=A`) and chained
///    (`pattern=A>B`). For chained rules the first ref is the directory.
/// 3. Deduplicate by (dev,inode): multiple rules (e.g. include/exclude
///    suffixes) may target the same directory — merge suffixes.
pub fn match_patterns_to_rules(
    patterns: &[ParsedPattern],
    rules: &[ParsedRule],
) -> Vec<ResolvedDirPolicy> {
    let pat_by_name: HashMap<&str, &ParsedPattern> =
        patterns.iter().map(|p| (p.name.as_str(), p)).collect();

    // Group resolved dir policies by (dev,inode) to deduplicate
    let mut by_key: HashMap<(u64, u64), ResolvedDirPolicy> = HashMap::new();

    for rule in rules {
        if rule.pattern_refs.is_empty() {
            continue;
        }
        // 勒索规则（type=1）由 parse_extort_rules / parse_extort_dir_rules 处理，
        // 不能落到 dir_policies/file_policies，否则目录型勒索会被误当成防篡改。
        // 全局信任目录（type=0，TDir_rule）表示信任/放通，也不应变成防篡改目录策略，
        // 否则像内置默认信任目录 /opt/osec/log 会被当成普通 dir_policy，
        // 读取其中的日志反而触发监控告警（n_type=3004）。
        // 自保规则（type=3）由 self_protect_dirs + protected_pids 独立承载，
        // 同样不能落到 dir_policies：否则自保关闭后 /opt/osec 仍被 file_switch
        // 管控，且自保开关无法真正关掉它。
        if rule.rule_type == 0 || rule.rule_type == 1 || rule.rule_type == 3 {
            continue;
        }

        // The first pattern_ref IS the directory pattern
        let primary_name = rule.pattern_refs.first().unwrap().as_str();
        let pattern = match pat_by_name.get(primary_name) {
            Some(p) => p,
            None => continue,
        };

        // Skip suffix-only patterns — no directory to key on
        let key = pattern.key.trim();
        if key.is_empty() || key.starts_with('.') {
            continue;
        }

        // Resolve directory → (dev, inode)
        let dir_key = match resolve_dir_to_key(key) {
            Some(dk) => dk,
            None => continue,
        };

        let ops_mask = compute_ops_mask(rule, pattern);
        let action = compute_action(rule);
        let recursive: u8 = if pattern.is_not_extend { 0 } else { 1 };
        let trust_rule: u8 = rule
            .tpnc
            .as_deref()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| *v >= 1 && *v <= 64)
            .map(|v| v as u8)
            .unwrap_or(0);

        // Collect suffixes from this rule's chain and related sub-rules
        let (filter_type, suffix_count, suffixes) =
            collect_suffixes_for_dir(primary_name, rules, patterns);

        let dk = (dir_key.dev, dir_key.inode);
        if let Some(existing) = by_key.get_mut(&dk) {
            // Merge: take the stricter action (DENY wins over ALLOW)
            if action == 1 {
                existing.policy.action = 1;
            }
            // OR ops (union of all operation restrictions)
            existing.policy.ops_mask |= ops_mask;
            if existing.policy.trust_rule == 0 && trust_rule != 0 {
                existing.policy.trust_rule = trust_rule;
            }
            // Merge suffixes
            if filter_type != 0 {
                existing.policy.filter_type = filter_type;
            }
            for i in 0..suffix_count as usize {
                if existing.policy.suffix_count < 8 {
                    existing.policy.suffixes[existing.policy.suffix_count as usize] = suffixes[i];
                    existing.policy.suffix_count += 1;
                }
            }
        } else {
            by_key.insert(
                dk,
                ResolvedDirPolicy {
                    key: dir_key,
                    path: key.to_string(),
                    policy: DirPolicy {
                        ops_mask,
                        action,
                        mode: 0,
                        recursive,
                        filter_type,
                        suffix_count,
                        trust_rule,
                        reserved: [0; 1],
                        suffixes,
                        exact_filename: [0; 32],
                    },
                },
            );
        }
    }

    by_key.into_values().collect()
}

/// 解析全局信任目录规则（type=0 / `target=TDir_rule`）。
///
/// 信任目录与防篡改/勒索规则语义相反：命中时完全跳过管控、不产生告警。
/// `isnot_extend=1` 表示只信任目录本身（whole_dir=0），否则信任整个子树。
pub fn parse_trusted_dirs(
    patterns: &[ParsedPattern],
    rules: &[ParsedRule],
) -> Vec<ResolvedTrustedDir> {
    let pat_by_name: HashMap<&str, &ParsedPattern> =
        patterns.iter().map(|p| (p.name.as_str(), p)).collect();

    let mut out = Vec::new();
    for rule in rules {
        if rule.rule_type != 0 || rule.pattern_refs.is_empty() {
            continue;
        }
        let primary_name = rule.pattern_refs.first().unwrap().as_str();
        let Some(pattern) = pat_by_name.get(primary_name) else {
            continue;
        };
        let path = pattern.key.trim();
        if path.is_empty() || path.starts_with('.') {
            continue;
        }
        let Some(key) = resolve_dir_to_key(path) else {
            continue;
        };
        out.push(ResolvedTrustedDir {
            key,
            path: path.to_string(),
            whole_dir: if pattern.is_not_extend { 0 } else { 1 },
        });
    }
    out
}

/// Collect suffix patterns linked to a directory rule via chained rules.
///
/// A directory rule like:
///   `target=ProtectDir_0,pattern=ProtectDir_0,protect_rw=31,type=2`
/// may have include-file sub-rules like:
///   `target=...,pattern=ProtectDir_0>protectIncFileExe_0_0,action=3,type=2`
/// and/or exclude-file sub-rules like:
///   `target=...,pattern=ProtectDir_0>protectExcFileExe_0_0,action=2,type=2`
///
/// action=3 → include-only (FILTER_SUFFIX=1)
/// action=2 → exclude (FILTER_EXCLUDE_SUFFIX=2)
fn collect_suffixes_for_dir(
    primary_name: &str,
    rules: &[ParsedRule],
    patterns: &[ParsedPattern],
) -> (u8, u8, [[u8; 8]; 8]) {
    let mut filter_type: u8 = 0; // FILTER_NONE
    let mut suffix_count: u8 = 0;
    let mut suffixes: [[u8; 8]; 8] = [[0u8; 8]; 8];

    // Find sub-rules that chain from this primary directory rule
    for rule in rules {
        if rule.pattern_refs.len() < 2 {
            continue;
        }
        if rule.pattern_refs.first().map(|s| s.as_str()) != Some(primary_name) {
            continue;
        }

        // Determine filter type from the sub-rule's action
        let ft = match rule.action {
            2 => 2, // exclude → FILTER_EXCLUDE_SUFFIX
            _ => 1, // include(3) or other → FILTER_SUFFIX
        };
        if filter_type == 0 {
            filter_type = ft;
        }

        // The last pattern_ref is the suffix pattern name
        let suffix_pat_name = match rule.pattern_refs.last() {
            Some(n) => n.as_str(),
            None => continue,
        };
        let suffix_pat = match patterns.iter().find(|p| p.name == suffix_pat_name) {
            Some(p) => p,
            None => continue,
        };

        let key = suffix_pat.key.trim();
        if key.starts_with('.') && key.len() > 1 {
            let s = &key[1..]; // strip leading '.'
            if suffix_count < 8 && s.len() <= 8 {
                let mut buf = [0u8; 8];
                let n = s.len().min(8);
                buf[..n].copy_from_slice(s.as_bytes());
                suffixes[suffix_count as usize] = buf;
                suffix_count += 1;
            }
        }
    }

    (filter_type, suffix_count, suffixes)
}

// ── 勒索防护（lesuo / exiport）解析 ──

/// 一条全局文件后缀勒索规则。
#[derive(Debug, Clone, Default)]
pub struct ParsedExtortRule {
    /// 去掉前导 '.' 的后缀，例如 "docx"
    pub suffix: String,
    /// TPNC 引用的信任进程规则号（type=1 rule 的 tpnc）
    pub rule_id: Option<u32>,
}

/// 目录型勒索规则（驱动 action=0 include dir）：该目录及子目录下的操作都要告警。
#[derive(Debug, Clone, Default)]
pub struct ParsedExtortDirRule {
    pub path: String,
    pub rule_id: Option<u32>,
}

/// 解析目录型勒索规则（rule type=1 + action=0，pattern key 为目录路径）。
pub fn parse_extort_dir_rules(
    patterns: &[ParsedPattern],
    rules: &[ParsedRule],
) -> Vec<ParsedExtortDirRule> {
    let pat_by_name: HashMap<&str, &ParsedPattern> =
        patterns.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut out: Vec<ParsedExtortDirRule> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for rule in rules {
        if rule.rule_type != 1 || rule.action != 0 {
            continue;
        }
        let Some(primary) = rule.pattern_refs.first() else {
            continue;
        };
        let Some(pat) = pat_by_name.get(primary.as_str()) else {
            continue;
        };
        let key = pat.key.trim();
        if key.is_empty() || key.starts_with('.') || !key.starts_with('/') {
            continue;
        }
        if !seen.insert(key.to_string()) {
            continue;
        }
        out.push(ParsedExtortDirRule {
            path: key.to_string(),
            rule_id: rule.tpnc.as_deref().and_then(|v| v.parse().ok()),
        });
    }
    out
}

/// 勒索信任进程条目（来自 true_process_rt：`hash,rule_id,99`）。
#[derive(Debug, Clone, Default)]
pub struct ParsedTrueProcess {
    pub hash: String,
    pub rule_id: u32,
    pub rule_type: u32,
}

/// 从 DPI pattern/rule 文本中解析勒索后缀规则。
///
/// 驱动语义：rule type=1(lesuo) + action=3(include file) + pattern key 以 '.'
/// 开头，例如 `name=exiportInfo_0,key=.docx,offset=-5`。这些规则是全局后缀，
/// 不能落到按目录 inode 索引的 dir_policies 中，单独解析给 extort_rules map。
pub fn parse_extort_rules(
    patterns: &[ParsedPattern],
    rules: &[ParsedRule],
) -> Vec<ParsedExtortRule> {
    let pat_by_name: HashMap<&str, &ParsedPattern> =
        patterns.iter().map(|p| (p.name.as_str(), p)).collect();

    let mut out: Vec<ParsedExtortRule> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for rule in rules {
        if rule.rule_type != 1 || rule.action != 3 {
            continue;
        }
        let Some(primary) = rule.pattern_refs.first() else {
            continue;
        };
        let Some(pat) = pat_by_name.get(primary.as_str()) else {
            continue;
        };
        let key = pat.key.trim();
        if !key.starts_with('.') || key.len() < 2 {
            continue;
        }
        let mut suffix = &key[1..];
        // 容错：策略里 file_suffix 本身带 '.' 时避免出现 "..docx"
        while let Some(stripped) = suffix.strip_prefix('.') {
            suffix = stripped;
        }
        if suffix.is_empty() || suffix.len() > super::types::MAX_EXTORT_SUFFIX {
            continue;
        }
        if !seen.insert(suffix.to_string()) {
            continue;
        }
        out.push(ParsedExtortRule {
            suffix: suffix.to_string(),
            rule_id: rule.tpnc.as_deref().and_then(|v| v.parse().ok()),
        });
        if out.len() >= super::types::MAX_EXTORT_RULES as usize {
            break;
        }
    }
    out
}

/// 解析 true_process_rt 文本：每行 `hash,rule_id,rule_type`。
pub fn parse_true_processes(text: &str) -> Vec<ParsedTrueProcess> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split(',');
        let (Some(hash), Some(rule_id), Some(rule_type)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let hash = hash.trim();
        if hash.is_empty() {
            continue;
        }
        let Ok(rule_id) = rule_id.trim().parse::<u32>() else {
            continue;
        };
        let Ok(rule_type) = rule_type.trim().parse::<u32>() else {
            continue;
        };
        out.push(ParsedTrueProcess {
            hash: hash.to_string(),
            rule_id,
            rule_type,
        });
    }
    out
}

/// Map `protect_rw` bitmask from rule to eBPF `ops_mask` bitmask.
///
/// Driver `protect_rw` bits (from gnHead.h):
///   bit0 = read, bit1 = write, bit2 = delete, bit3 = rename, bit4 = create
///
/// eBPF `ops_mask` (from file_agent.bpf.c):
///   OP_READ(1) | OP_WRITE(2) | OP_MODIFY(4) | OP_CREATE(8) | OP_DELETE(16) | OP_RENAME(32)
fn compute_ops_mask(rule: &ParsedRule, _pattern: &ParsedPattern) -> u8 {
    let rw = rule.protect_rw;

    // rule_type=1 (extortion) → all operations
    // rule_type=2 (tamper) → map protect_rw bits
    // rule_type=3 (self-protection) → all operations
    // rule_type=0 (global trust) → all operations (for allow listing)

    if rule.rule_type == 1 || rule.rule_type == 3 {
        // Extortion / self-protection: block create, write, delete, rename
        return OP_CREATE | OP_WRITE | OP_DELETE | OP_RENAME;
    }

    if rule.rule_type == 0 {
        // Global trust dir: trust all operations (allow)
        return OP_READ | OP_WRITE | OP_CREATE | OP_DELETE | OP_RENAME;
    }

    // rule_type == 2 (tamper): map protect_rw bits
    if rw == 0 {
        // inherit — default to all ops
        return OP_READ | OP_WRITE | OP_CREATE | OP_DELETE | OP_RENAME;
    }

    let mut mask: u8 = 0;
    if rw & 1 != 0 {
        mask |= OP_READ;
    } // bit0: read
    if rw & 2 != 0 {
        mask |= OP_WRITE;
    } // bit1: write
    if rw & 4 != 0 {
        mask |= OP_DELETE;
    } // bit2: delete
    if rw & 8 != 0 {
        mask |= OP_RENAME;
    } // bit3: rename
    if rw & 16 != 0 {
        mask |= OP_CREATE;
    } // bit4: create
    mask
}

/// Determine the eBPF action from the DPI rule action.
///
/// DPI action values: 1=allow, 2=exclude, 3=include (deny).
/// Returns: ACTION_ALLOW(0) or ACTION_DENY(1).
fn compute_action(rule: &ParsedRule) -> u8 {
    match rule.action {
        1 => 0, // allow
        _ => 1, // include(3) or exclude(2) → deny
    }
}

/// Resolve a directory path to its (dev, inode) tuple via `stat()`.
pub fn resolve_dir_to_key(dir: &str) -> Option<DirKey> {
    let meta = std::fs::metadata(dir).ok()?;
    // On Linux, std::fs::Metadata exposes dev() and ino()
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::fs::MetadataExt;
        let dev = meta.st_dev();
        let inode = meta.st_ino();
        Some(DirKey { dev, inode })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux: try the portable approach
        // std doesn't expose dev/inode portably; fall back
        let _ = meta;
        None
    }
}

/// Check if a path exists and is a directory (or a parent is).
/// For suffix patterns we can't resolve — skip them.
pub fn path_is_accessible_dir(path: &str) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

// ── Tests ──

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_extortion_pattern() {
        let line = "name=exiportInfo_0,key=.docx,offset=-5";
        let p = parse_pattern_line(line).unwrap();
        assert_eq!(p.name, "exiportInfo_0");
        assert_eq!(p.key, ".docx");
        assert_eq!(p.offset, Some(-5));
        assert_eq!(p.pattern_type, 0);
    }

    #[test]
    fn test_parse_tamper_pattern() {
        let line = "name=ProtectDir_0,type=2,key=/etc/important,depth=15,case_offset=1";
        let p = parse_pattern_line(line).unwrap();
        assert_eq!(p.name, "ProtectDir_0");
        assert_eq!(p.key, "/etc/important");
        assert_eq!(p.pattern_type, 2);
        assert_eq!(p.depth, Some(15));
        assert!(p.case_offset);
    }

    #[test]
    fn test_parse_pattern_not_extend() {
        let line = "name=ProtectDir_0,type=2,key=/etc/important,isnot_extend=1";
        let p = parse_pattern_line(line).unwrap();
        assert!(p.is_not_extend);
    }

    #[test]
    fn test_parse_extortion_rule() {
        let line = "target=exiportInfo_0,pattern=exiportInfo_0,action=3,type=1";
        let r = parse_rule_line(line).unwrap();
        assert_eq!(r.target, "exiportInfo_0");
        assert_eq!(r.pattern_refs, vec!["exiportInfo_0"]);
        assert_eq!(r.action, 3);
        assert_eq!(r.rule_type, 1);
    }

    #[test]
    fn test_parse_tamper_rule() {
        let line = "target=ProtectDir_0,pattern=ProtectDir_0,rule_idx=0,protect_rw=31,type=2";
        let r = parse_rule_line(line).unwrap();
        assert_eq!(r.pattern_refs, vec!["ProtectDir_0"]);
        assert_eq!(r.protect_rw, 31);
        assert_eq!(r.rule_idx.as_deref(), Some("0"));
        assert_eq!(r.rule_type, 2);
    }

    #[test]
    fn test_parse_chained_rule() {
        let line = "target=protectIncFileExe_0,pattern=ProtectDir_0>protectIncFileExe_0_0,rule_idx=0,action=3,protect_rw=31,type=2";
        let r = parse_rule_line(line).unwrap();
        assert_eq!(
            r.pattern_refs,
            vec!["ProtectDir_0", "protectIncFileExe_0_0"]
        );
        assert_eq!(r.action, 3);
    }

    #[test]
    fn test_parse_self_protection_rule() {
        let line = "target=self,pattern=self_1,type=3";
        let r = parse_rule_line(line).unwrap();
        assert_eq!(r.target, "self");
        assert_eq!(r.rule_type, 3);
    }

    #[test]
    fn test_parse_global_trust_rule() {
        let line = "target=TDir_rule,type=0,pattern=trueDir_0";
        let r = parse_rule_line(line).unwrap();
        assert_eq!(r.rule_type, 0);
    }

    #[test]
    fn test_parse_trusted_dirs() {
        let pats = parse_patterns(
            "name=trueDir_0,key=/tmp,isnot_extend=1,pkt_len=-1,case_offset=1\n\
             name=trueDir_1,key=/var,case_offset=1\n",
        );
        let rules = parse_rules(
            "target=TDir_rule,type=0,pattern=trueDir_0\n\
             target=TDir_rule,type=0,pattern=trueDir_1\n\
             target=ProtectDir_0,pattern=ProtectDir_0,action=3,type=2\n",
        );
        let out = parse_trusted_dirs(&pats, &rules);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].path, "/tmp");
        assert_eq!(out[0].whole_dir, 0);
        assert_eq!(out[1].path, "/var");
        assert_eq!(out[1].whole_dir, 1);
    }

    #[test]
    fn test_global_trust_dir_not_written_as_dir_policy() {
        // 信任目录(type=0)表示放通，不能被解析成 dir_policies，
        // 否则信任目录里的文件读取会被当成防篡改监控产生告警。
        // 用 /tmp 保证目录一定存在，避免 resolve_dir_to_key 失败导致假通过。
        let pats = parse_patterns("name=trueDir_0,key=/tmp,isnot_extend=1,pkt_len=-1,case_offset=1\n");
        let rules = parse_rules("target=TDir_rule,type=0,pattern=trueDir_0\n");
        assert!(match_patterns_to_rules(&pats, &rules).is_empty());
    }

    #[test]
    fn test_self_protection_rule_not_written_as_dir_policy() {
        // 自保(type=3)由 self_protect_dirs + protected_pids 独立承载，
        // 不能落到 dir_policies，否则自保关闭后 /opt/osec 仍被 file_switch 管控。
        let pats = parse_patterns("name=self_2,key=/tmp,pkt_len=-1,case_offset=1\n");
        let rules = parse_rules("target=self,pattern=self_2,type=3\n");
        assert!(match_patterns_to_rules(&pats, &rules).is_empty());
    }

    #[test]
    fn test_compute_ops_mask_tamper_all() {
        let rule = ParsedRule {
            rule_type: 2,
            protect_rw: 31, // all bits set
            ..Default::default()
        };
        let pat = ParsedPattern::default();
        let mask = compute_ops_mask(&rule, &pat);
        assert_eq!(mask, OP_READ | OP_WRITE | OP_DELETE | OP_CREATE | OP_RENAME);
    }

    #[test]
    fn test_compute_ops_mask_extortion() {
        let rule = ParsedRule {
            rule_type: 1,
            ..Default::default()
        };
        let pat = ParsedPattern::default();
        let mask = compute_ops_mask(&rule, &pat);
        assert_eq!(mask, OP_CREATE | OP_WRITE | OP_DELETE | OP_RENAME);
    }

    #[test]
    fn test_parse_extort_suffix_rules() {
        let pats = parse_patterns(
            "name=exiportInfo_0,key=.docx,offset=-5\nname=exiportInfo_1,key=.pdf,offset=-4\n",
        );
        let rules = parse_rules(
            "target=exiportInfo_0,pattern=exiportInfo_0,action=3,TPNC=1,type=1\n             target=exiportInfo_1,pattern=exiportInfo_1,action=3,type=1\n",
        );
        let out = parse_extort_rules(&pats, &rules);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].suffix, "docx");
        assert_eq!(out[0].rule_id, Some(1));
        assert_eq!(out[1].suffix, "pdf");
        assert_eq!(out[1].rule_id, None);
    }

    #[test]
    fn test_parse_true_processes() {
        let out = parse_true_processes(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,1,99\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,2,88\n",
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].rule_id, 1);
        assert_eq!(out[0].rule_type, 99);
        assert_eq!(out[1].rule_type, 88);
    }

    #[test]
    fn test_parse_patterns_multiline() {
        let text = "name=a,key=/tmp\nname=b,key=.txt,offset=-4\n";
        let pats = parse_patterns(text);
        assert_eq!(pats.len(), 2);
    }

    #[test]
    fn test_parse_rules_multiline() {
        let text = "target=a,pattern=a,action=3,type=1\ntarget=b,pattern=b,action=1,type=2\n";
        let rules = parse_rules(text);
        assert_eq!(rules.len(), 2);
    }
}

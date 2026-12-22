use crate::error::PolicyError;
use lg_core::Policy;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    policy: Vec<Policy>,
}

pub fn load_policy_file(path: &Path) -> Result<Vec<Policy>, PolicyError> {
    let raw = fs::read_to_string(path).map_err(|source| PolicyError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let file: PolicyFile = toml::from_str(&raw).map_err(|source| PolicyError::Parse {
        path: path.display().to_string(),
        source,
    })?;
    validate_policies(&file.policy)?;
    Ok(file.policy)
}

pub fn load_policy_dir(dir: &Path) -> Result<Vec<Policy>, PolicyError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut files: Vec<_> = fs::read_dir(dir)
        .map_err(|source| PolicyError::Io {
            path: dir.display().to_string(),
            source,
        })?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("toml")
        })
        .collect();
    files.sort();

    let mut policies = Vec::new();
    for file in files {
        policies.extend(load_policy_file(&file)?);
    }

    validate_policies(&policies)?;
    Ok(policies)
}

pub fn validate_policies(policies: &[Policy]) -> Result<(), PolicyError> {
    let mut seen = HashSet::new();
    for policy in policies {
        let id = policy.id.as_str().trim();
        if id.is_empty() {
            return Err(PolicyError::Invalid(
                "policy id must not be empty".to_string(),
            ));
        }
        if !seen.insert(id.to_string()) {
            return Err(PolicyError::Invalid(format!(
                "duplicate policy id: {}",
                policy.id
            )));
        }
        if let Some(rate) = policy.gray.sample_rate {
            if !(0.0..=1.0).contains(&rate) || rate.is_nan() {
                return Err(PolicyError::Invalid(format!(
                    "policy '{}': gray.sample_rate must be within 0..=1",
                    policy.id
                )));
            }
        }
        if let Some(confidence) = policy.match_rule.min_confidence {
            if !(0.0..=1.0).contains(&confidence) || confidence.is_nan() {
                return Err(PolicyError::Invalid(format!(
                    "policy '{}': min_confidence must be within 0..=1",
                    policy.id
                )));
            }
        }
        if policy
            .match_rule
            .path_prefixes
            .iter()
            .any(|prefix| prefix.is_empty())
        {
            return Err(PolicyError::Invalid(format!(
                "policy '{}': path_prefixes must not contain an empty string",
                policy.id
            )));
        }
    }
    Ok(())
}

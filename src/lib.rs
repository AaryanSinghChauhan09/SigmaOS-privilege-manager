//! SigmaOS privilege manager (sudo/doas replacement).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug)]
pub enum PrivilegeError { InvalidRule(String), }
impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::InvalidRule(e) => write!(f, "invalid rule: {e}"), }
    }
}
impl std::error::Error for PrivilegeError {}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PrivilegeRule { pub id: String, pub user: String, pub command: String, pub nopasswd: bool }

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PrivilegeConfig { pub rules: BTreeMap<String, PrivilegeRule> }

impl PrivilegeConfig {
    pub fn new() -> Self { Self { rules: BTreeMap::new() } }
    pub fn add_rule(&mut self, rule: PrivilegeRule) -> Result<(), PrivilegeError> {
        if rule.user.is_empty() { return Err(PrivilegeError::InvalidRule("user empty".into())); }
        self.rules.insert(rule.id.clone(), rule);
        Ok(())
    }
    pub fn list_rules(&self) -> Vec<&PrivilegeRule> { self.rules.values().collect() }
    pub fn to_json(&self) -> Result<String, serde_json::Error> { serde_json::to_string_pretty(self) }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> { serde_json::from_str(s) }
}

#[cfg(test)]
mod tests { use super::*; #[test] fn test_add_rule() { let mut cfg = PrivilegeConfig::new(); cfg.add_rule(PrivilegeRule { id: "1".to_string(), user: "sigmaos".to_string(), command: "/usr/bin/pacman".to_string(), nopasswd: false }).unwrap(); assert_eq!(cfg.list_rules().len(), 1); } }

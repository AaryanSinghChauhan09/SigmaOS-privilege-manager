//! SigmaOS privilege manager for sudo/doas-like privilege escalation.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in privilege management.
#[derive(Debug, Error)]
pub enum PrivilegeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Invalid privilege rule: {0}")]
    InvalidRule(String),
    #[error("Rule not found: {0}")]
    RuleNotFound(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
}

/// Privilege level.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub enum PrivilegeLevel {
    None,
    User,
    Admin,
    Root,
}

impl PrivilegeLevel {
    /// Returns the string representation.
    pub fn as_str(&self) -> &str {
        match self {
            PrivilegeLevel::None => "none",
            PrivilegeLevel::User => "user",
            PrivilegeLevel::Admin => "admin",
            PrivilegeLevel::Root => "root",
        }
    }

    /// Parses a privilege level from string.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "none" => Some(PrivilegeLevel::None),
            "user" => Some(PrivilegeLevel::User),
            "admin" => Some(PrivilegeLevel::Admin),
            "root" => Some(PrivilegeLevel::Root),
            _ => None,
        }
    }
}

/// Command match type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CommandMatch {
    Exact(String),
    Prefix(String),
    Pattern(String),
    Any,
}

impl CommandMatch {
    /// Checks if a command matches this rule.
    pub fn matches(&self, command: &str) -> bool {
        match self {
            CommandMatch::Exact(cmd) => command == cmd,
            CommandMatch::Prefix(prefix) => command.starts_with(prefix),
            CommandMatch::Pattern(pattern) => {
                // Simple glob-like matching
                let parts: Vec<&str> = pattern.split('*').collect();
                if parts.len() == 1 {
                    command == pattern
                } else {
                    let mut pos = 0;
                    for (i, part) in parts.iter().enumerate() {
                        if part.is_empty() {
                            continue;
                        }
                        if let Some(idx) = command[pos..].find(part) {
                            pos += idx + part.len();
                        } else {
                            return false;
                        }
                        if i == parts.len() - 1 && !command[pos..].is_empty() {
                            return false;
                        }
                    }
                    true
                }
            }
            CommandMatch::Any => true,
        }
    }
}

/// Privilege rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeRule {
    pub id: String,
    pub user: String,
    pub group: Option<String>,
    pub command_match: CommandMatch,
    pub privilege_level: PrivilegeLevel,
    pub nopasswd: bool,
    pub noexec: bool,
    pub logfile: Option<String>,
    pub timestamp_timeout: Option<u32>, // seconds
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl PrivilegeRule {
    /// Creates a new privilege rule.
    pub fn new(user: String, command_match: CommandMatch, privilege_level: PrivilegeLevel) -> Self {
        let now = Utc::now();
        Self {
            id: format!("rule-{}", now.timestamp()),
            user,
            group: None,
            command_match,
            privilege_level,
            nopasswd: false,
            noexec: false,
            logfile: None,
            timestamp_timeout: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Sets the group for the rule.
    pub fn set_group(&mut self, group: String) {
        self.group = Some(group);
        self.updated_at = Utc::now();
    }

    /// Sets nopasswd flag.
    pub fn set_nopasswd(&mut self, nopasswd: bool) {
        self.nopasswd = nopasswd;
        self.updated_at = Utc::now();
    }

    /// Sets noexec flag.
    pub fn set_noexec(&mut self, noexec: bool) {
        self.noexec = noexec;
        self.updated_at = Utc::now();
    }

    /// Sets logfile.
    pub fn set_logfile(&mut self, logfile: String) {
        self.logfile = Some(logfile);
        self.updated_at = Utc::now();
    }

    /// Sets timestamp timeout.
    pub fn set_timestamp_timeout(&mut self, timeout: u32) {
        self.timestamp_timeout = Some(timeout);
        self.updated_at = Utc::now();
    }

    /// Checks if rule applies to a user.
    pub fn applies_to_user(&self, user: &str) -> bool {
        self.user == user || self.user == "ALL"
    }

    /// Checks if rule applies to a group.
    pub fn applies_to_group(&self, group: &str) -> bool {
        self.group.as_ref().map(|g| g == group).unwrap_or(false)
    }

    /// Checks if command matches the rule.
    pub fn command_matches(&self, command: &str) -> bool {
        self.command_match.matches(command)
    }
}

/// Privilege configuration state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeConfigState {
    pub rules: HashMap<String, PrivilegeRule>,
    pub default_privilege_level: PrivilegeLevel,
    pub require_password: bool,
    pub log_commands: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl PrivilegeConfigState {
    /// Creates a new privilege configuration state.
    pub fn new() -> Self {
        let now = Utc::now();
        Self {
            rules: HashMap::new(),
            default_privilege_level: PrivilegeLevel::User,
            require_password: true,
            log_commands: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Sets default privilege level.
    pub fn set_default_privilege_level(&mut self, level: PrivilegeLevel) {
        self.default_privilege_level = level;
        self.updated_at = Utc::now();
    }

    /// Sets whether password is required.
    pub fn set_require_password(&mut self, require: bool) {
        self.require_password = require;
        self.updated_at = Utc::now();
    }

    /// Sets whether to log commands.
    pub fn set_log_commands(&mut self, log: bool) {
        self.log_commands = log;
        self.updated_at = Utc::now();
    }
}

impl Default for PrivilegeConfigState {
    fn default() -> Self {
        Self::new()
    }
}

/// Privilege manager for privilege escalation management.
pub struct PrivilegeManager {
    pub state: PrivilegeConfigState,
    pub state_path: PathBuf,
}

impl PrivilegeManager {
    /// Creates a new privilege manager.
    pub fn new(state_path: PathBuf) -> Result<Self, PrivilegeError> {
        let state = if state_path.exists() {
            let content = fs::read_to_string(&state_path)?;
            serde_json::from_str(&content)?
        } else {
            PrivilegeConfigState::new()
        };

        Ok(Self { state, state_path })
    }

    /// Saves the current state.
    pub fn save(&self) -> Result<(), PrivilegeError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.state)?;
        fs::write(&self.state_path, json)?;
        Ok(())
    }

    /// Adds a privilege rule.
    pub fn add_rule(&mut self, rule: PrivilegeRule) -> Result<(), PrivilegeError> {
        if rule.user.is_empty() {
            return Err(PrivilegeError::InvalidRule("user cannot be empty".into()));
        }
        self.state.rules.insert(rule.id.clone(), rule);
        self.state.updated_at = Utc::now();
        Ok(())
    }

    /// Removes a privilege rule.
    pub fn remove_rule(&mut self, rule_id: &str) -> Result<bool, PrivilegeError> {
        let removed = self.state.rules.remove(rule_id).is_some();
        if removed {
            self.state.updated_at = Utc::now();
        }
        Ok(removed)
    }

    /// Gets a privilege rule by ID.
    pub fn get_rule(&self, rule_id: &str) -> Option<&PrivilegeRule> {
        self.state.rules.get(rule_id)
    }

    /// Gets a mutable privilege rule by ID.
    pub fn get_rule_mut(&mut self, rule_id: &str) -> Option<&mut PrivilegeRule> {
        self.state.rules.get_mut(rule_id)
    }

    /// Lists all privilege rules.
    pub fn list_rules(&self) -> Vec<&PrivilegeRule> {
        self.state.rules.values().collect()
    }

    /// Lists rules for a user.
    pub fn list_rules_for_user(&self, user: &str) -> Vec<&PrivilegeRule> {
        self.state
            .rules
            .values()
            .filter(|r| r.applies_to_user(user))
            .collect()
    }

    /// Lists rules for a group.
    pub fn list_rules_for_group(&self, group: &str) -> Vec<&PrivilegeRule> {
        self.state
            .rules
            .values()
            .filter(|r| r.applies_to_group(group))
            .collect()
    }

    /// Checks if a user can execute a command.
    pub fn can_execute(
        &self,
        user: &str,
        command: &str,
        groups: &[String],
    ) -> Result<PrivilegeLevel, PrivilegeError> {
        let mut highest_level = PrivilegeLevel::None;
        let mut found_rule = false;

        // Check user-specific rules
        for rule in self.state.rules.values() {
            if rule.applies_to_user(user) && rule.command_matches(command) {
                // If rule has a group, check if user is in that group
                if let Some(group) = &rule.group {
                    if !groups.contains(group) {
                        continue;
                    }
                }
                found_rule = true;
                if rule.privilege_level > highest_level {
                    highest_level = rule.privilege_level.clone();
                }
            }
        }

        // Check group rules
        for group in groups {
            for rule in self.state.rules.values() {
                if rule.applies_to_group(group) && rule.command_matches(command) {
                    found_rule = true;
                    if rule.privilege_level > highest_level {
                        highest_level = rule.privilege_level.clone();
                    }
                }
            }
        }

        // If no rule found, use default privilege level
        if !found_rule {
            highest_level = self.state.default_privilege_level.clone();
        }

        Ok(highest_level)
    }

    /// Checks if a user needs password for a command.
    pub fn needs_password(
        &self,
        user: &str,
        command: &str,
        groups: &[String],
    ) -> Result<bool, PrivilegeError> {
        let level = self.can_execute(user, command, groups)?;

        // If privilege level is None, no password needed (but command will fail)
        if level == PrivilegeLevel::None {
            return Ok(false);
        }

        // Check if any matching rule has nopasswd
        for rule in self.state.rules.values() {
            if (rule.applies_to_user(user) || groups.iter().any(|g| rule.applies_to_group(g)))
                && rule.command_matches(command)
                && rule.nopasswd
            {
                return Ok(false);
            }
        }

        // Check global require_password setting
        if self.state.require_password {
            return Ok(true);
        }

        Ok(false)
    }

    /// Logs a command execution.
    pub fn log_command(
        &self,
        user: &str,
        command: &str,
        level: PrivilegeLevel,
    ) -> Result<(), PrivilegeError> {
        if self.state.log_commands {
            // In a real implementation, this would write to a log file
            // For now, just return Ok
            Ok(())
        } else {
            Ok(())
        }
    }

    /// Sets default privilege level.
    pub fn set_default_privilege_level(&mut self, level: PrivilegeLevel) {
        self.state.set_default_privilege_level(level);
    }

    /// Sets whether password is required.
    pub fn set_require_password(&mut self, require: bool) {
        self.state.set_require_password(require);
    }

    /// Sets whether to log commands.
    pub fn set_log_commands(&mut self, log: bool) {
        self.state.set_log_commands(log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_privilege_level_parsing() {
        assert_eq!(PrivilegeLevel::from_str("none"), Some(PrivilegeLevel::None));
        assert_eq!(PrivilegeLevel::from_str("user"), Some(PrivilegeLevel::User));
        assert_eq!(
            PrivilegeLevel::from_str("admin"),
            Some(PrivilegeLevel::Admin)
        );
        assert_eq!(PrivilegeLevel::from_str("root"), Some(PrivilegeLevel::Root));
        assert_eq!(PrivilegeLevel::from_str("invalid"), None);
    }

    #[test]
    fn test_command_match_exact() {
        let matcher = CommandMatch::Exact("/usr/bin/pacman".to_string());
        assert!(matcher.matches("/usr/bin/pacman"));
        assert!(!matcher.matches("/usr/bin/apt"));
    }

    #[test]
    fn test_command_match_prefix() {
        let matcher = CommandMatch::Prefix("/usr/bin/".to_string());
        assert!(matcher.matches("/usr/bin/pacman"));
        assert!(matcher.matches("/usr/bin/apt"));
        assert!(!matcher.matches("/bin/sh"));
    }

    #[test]
    fn test_command_match_pattern() {
        let matcher = CommandMatch::Pattern("/usr/bin/*".to_string());
        assert!(matcher.matches("/usr/bin/pacman"));
        assert!(matcher.matches("/usr/bin/apt"));
        assert!(!matcher.matches("/bin/sh"));
    }

    #[test]
    fn test_command_match_any() {
        let matcher = CommandMatch::Any;
        assert!(matcher.matches("/usr/bin/pacman"));
        assert!(matcher.matches("/bin/sh"));
        assert!(matcher.matches("anything"));
    }

    #[test]
    fn test_privilege_rule_creation() {
        let rule = PrivilegeRule::new(
            "sigmaos".to_string(),
            CommandMatch::Exact("/usr/bin/pacman".to_string()),
            PrivilegeLevel::Admin,
        );
        assert_eq!(rule.user, "sigmaos");
        assert_eq!(rule.privilege_level, PrivilegeLevel::Admin);
        assert!(!rule.nopasswd);
        assert!(!rule.noexec);
    }

    #[test]
    fn test_privilege_config_state_creation() {
        let state = PrivilegeConfigState::new();
        assert_eq!(state.default_privilege_level, PrivilegeLevel::User);
        assert!(state.require_password);
        assert!(state.log_commands);
        assert_eq!(state.rules.len(), 0);
    }

    #[test]
    fn test_privilege_manager_creation() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let manager = PrivilegeManager::new(state_path).unwrap();
        assert_eq!(manager.state.rules.len(), 0);
    }

    #[test]
    fn test_add_rule() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let mut manager = PrivilegeManager::new(state_path).unwrap();

        let rule = PrivilegeRule::new(
            "sigmaos".to_string(),
            CommandMatch::Exact("/usr/bin/pacman".to_string()),
            PrivilegeLevel::Admin,
        );
        let rule_id = rule.id.clone();
        manager.add_rule(rule).unwrap();

        assert_eq!(manager.state.rules.len(), 1);
        assert!(manager.get_rule(&rule_id).is_some());
    }

    #[test]
    fn test_remove_rule() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let mut manager = PrivilegeManager::new(state_path).unwrap();

        let rule = PrivilegeRule::new(
            "sigmaos".to_string(),
            CommandMatch::Exact("/usr/bin/pacman".to_string()),
            PrivilegeLevel::Admin,
        );
        let rule_id = rule.id.clone();
        manager.add_rule(rule).unwrap();
        assert_eq!(manager.state.rules.len(), 1);

        let removed = manager.remove_rule(&rule_id).unwrap();
        assert!(removed);
        assert_eq!(manager.state.rules.len(), 0);
    }

    #[test]
    fn test_can_execute() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let mut manager = PrivilegeManager::new(state_path).unwrap();

        let rule = PrivilegeRule::new(
            "sigmaos".to_string(),
            CommandMatch::Exact("/usr/bin/pacman".to_string()),
            PrivilegeLevel::Admin,
        );
        manager.add_rule(rule).unwrap();

        // Test user with rule
        let level = manager
            .can_execute("sigmaos", "/usr/bin/pacman", &[])
            .unwrap();
        assert_eq!(level, PrivilegeLevel::Admin);

        // Test user without rule
        let level = manager
            .can_execute("other", "/usr/bin/pacman", &[])
            .unwrap();
        assert_eq!(level, PrivilegeLevel::User); // default
    }

    #[test]
    fn test_needs_password() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let mut manager = PrivilegeManager::new(state_path).unwrap();

        let mut rule = PrivilegeRule::new(
            "sigmaos".to_string(),
            CommandMatch::Exact("/usr/bin/pacman".to_string()),
            PrivilegeLevel::Admin,
        );
        rule.set_nopasswd(true);
        manager.add_rule(rule).unwrap();

        // Test nopasswd rule
        let needs = manager
            .needs_password("sigmaos", "/usr/bin/pacman", &[])
            .unwrap();
        assert!(!needs);

        // Test command without rule
        let needs = manager
            .needs_password("sigmaos", "/usr/bin/apt", &[])
            .unwrap();
        assert!(needs); // default requires password
    }

    #[test]
    fn test_group_rules() {
        let temp_dir = tempdir().unwrap();
        let state_path = temp_dir.path().join("privileges.json");
        let mut manager = PrivilegeManager::new(state_path).unwrap();

        let mut rule = PrivilegeRule::new(
            "ALL".to_string(),
            CommandMatch::Exact("/usr/bin/systemctl".to_string()),
            PrivilegeLevel::Admin,
        );
        rule.set_group("wheel".to_string());
        manager.add_rule(rule).unwrap();

        // Test group member
        let level = manager
            .can_execute("sigmaos", "/usr/bin/systemctl", &["wheel".to_string()])
            .unwrap();
        assert_eq!(level, PrivilegeLevel::Admin);

        // Test non-group member
        let level = manager
            .can_execute("sigmaos", "/usr/bin/systemctl", &["users".to_string()])
            .unwrap();
        assert_eq!(level, PrivilegeLevel::User); // default
    }
}

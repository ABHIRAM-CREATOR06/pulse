use std::{error::Error, fmt};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Mode {
    Block,
    Warn,
    Redact,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Category {
    CloudKeys,
    PaymentCards,
    Pii,
    Custom,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Severity {
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub severity: Severity,
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    pub enabled: bool,
    pub mode: Mode,
    pub cloud_keys: bool,
    pub payment_cards: bool,
    pub pii: bool,
    pub custom_rules: Vec<CustomRule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: Mode::Block,
            cloud_keys: true,
            payment_cards: true,
            pii: true,
            custom_rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Violation {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub category_label: &'static str,
    pub severity: Severity,
    /// Plaintext from the message. Keep this value in memory only; persist
    /// `masked_snippet` instead when an audit record is required.
    pub matched_text: String,
    pub masked_snippet: String,
    /// UTF-8 byte offset into the original message.
    pub index: usize,
    pub description: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanResult {
    pub clean: bool,
    pub has_violation: bool,
    pub enabled: bool,
    pub mode: Mode,
    pub violations: Vec<Violation>,
    pub redacted_text: String,
}

#[derive(Debug)]
pub struct ConfigError {
    rule_id: String,
    message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid DLP rule {}: {}", self.rule_id, self.message)
    }
}

impl Error for ConfigError {}

#[derive(Clone)]
struct Rule {
    id: String,
    name: String,
    category: Category,
    category_label: &'static str,
    severity: Severity,
    description: String,
    regex: Regex,
    validate_luhn: bool,
    validate_ssn: bool,
}

pub struct Engine {
    config: Config,
    rules: Vec<Rule>,
}

impl Engine {
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        let mut rules = builtin_rules()?;

        for custom in config.custom_rules.iter().filter(|rule| rule.enabled) {
            if custom.pattern.is_empty() || custom.pattern.len() > 4096 {
                return Err(ConfigError {
                    rule_id: custom.id.clone(),
                    message: "pattern must contain 1 to 4096 bytes".into(),
                });
            }

            let mut builder = RegexBuilder::new(&custom.pattern);
            builder.case_insensitive(true);
            // Rust's regex engine has linear-time search and no backtracking,
            // which makes user-provided patterns safer than a backtracking
            // engine. Bound compiled automata size as well.
            builder.size_limit(1 << 20).dfa_size_limit(1 << 20);
            let regex = builder.build().map_err(|error| ConfigError {
                rule_id: custom.id.clone(),
                message: error.to_string(),
            })?;

            rules.push(Rule {
                id: if custom.id.is_empty() {
                    "CUSTOM".into()
                } else {
                    custom.id.clone()
                },
                name: if custom.name.is_empty() {
                    "Custom Pattern".into()
                } else {
                    custom.name.clone()
                },
                category: Category::Custom,
                category_label: "Custom Enterprise Rule",
                severity: custom.severity,
                description: format!("Custom regex: /{}/", custom.pattern),
                regex,
                validate_luhn: false,
                validate_ssn: false,
            });
        }

        Ok(Self { config, rules })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn scan(&self, text: &str) -> ScanResult {
        let mut result = ScanResult {
            clean: true,
            has_violation: false,
            enabled: self.config.enabled,
            mode: self.config.mode,
            violations: Vec::new(),
            redacted_text: text.to_owned(),
        };

        if !self.config.enabled || text.is_empty() {
            return result;
        }

        let mut redacted = text.to_owned();
        for rule in &self.rules {
            if !self.category_enabled(rule.category) {
                continue;
            }

            for matched in rule.regex.find_iter(text) {
                let matched_text = matched.as_str();
                if (rule.validate_luhn && !luhn_check(matched_text))
                    || (rule.validate_ssn && !valid_ssn(matched_text))
                {
                    continue;
                }

                let violation = Violation {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    category: rule.category,
                    category_label: rule.category_label,
                    severity: rule.severity,
                    matched_text: matched_text.to_owned(),
                    masked_snippet: mask_snippet(matched_text),
                    index: matched.start(),
                    description: rule.description.clone(),
                };

                let placeholder = format!("[REDACTED-DLP: {}]", rule.name);
                redacted = redacted.replacen(matched_text, &placeholder, 1);
                result.violations.push(violation);
            }
        }

        result.has_violation = !result.violations.is_empty();
        result.clean = !result.has_violation;
        result.redacted_text = redacted;
        result
    }

    fn category_enabled(&self, category: Category) -> bool {
        match category {
            Category::CloudKeys => self.config.cloud_keys,
            Category::PaymentCards => self.config.payment_cards,
            Category::Pii => self.config.pii,
            Category::Custom => true,
        }
    }
}

pub fn luhn_check(value: &str) -> bool {
    let digits: Vec<u32> = value
        .chars()
        .filter_map(|character| character.to_digit(10))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }

    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, digit)| {
            if index % 2 == 1 {
                let doubled = digit * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                *digit
            }
        })
        .sum();

    sum % 10 == 0
}

pub fn mask_snippet(value: &str) -> String {
    if value.is_empty() {
        return "[EMPTY]".into();
    }

    let characters: Vec<char> = value.trim().chars().collect();
    match characters.len() {
        0 => "[EMPTY]".into(),
        length @ 1..=6 => "*".repeat(length),
        length @ 7..=12 => format!(
            "{}{}{}",
            characters[..2].iter().collect::<String>(),
            "*".repeat(length - 4),
            characters[length - 2..].iter().collect::<String>()
        ),
        length => format!(
            "{}{}{}",
            characters[..4].iter().collect::<String>(),
            "•".repeat((length - 8).min(12)),
            characters[length - 4..].iter().collect::<String>()
        ),
    }
}

fn valid_ssn(value: &str) -> bool {
    let mut parts = value.split('-');
    let (Some(area), Some(group), Some(serial), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    area.len() == 3
        && group.len() == 2
        && serial.len() == 4
        && area.bytes().all(|byte| byte.is_ascii_digit())
        && group.bytes().all(|byte| byte.is_ascii_digit())
        && serial.bytes().all(|byte| byte.is_ascii_digit())
        && area != "000"
        && area != "666"
        && !area.starts_with('9')
        && group != "00"
        && serial != "0000"
}

fn builtin_rules() -> Result<Vec<Rule>, ConfigError> {
    let definitions = [
        (
            "AWS_ACCESS_KEY",
            "AWS Access Key ID",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::High,
            "Amazon Web Services 20-character Access Key ID",
            r"\bAKIA[0-9A-Z]{16}\b",
            false,
            false,
        ),
        (
            "AWS_SECRET_KEY",
            "AWS Secret Access Key",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::Critical,
            "AWS secret credentials assignment",
            r#"\b(?:aws_secret_access_key|aws_sec_key)[\s:=]+['"]?[A-Za-z0-9/+=]{40}['"]?\b"#,
            false,
            false,
        ),
        (
            "GITHUB_TOKEN",
            "GitHub Personal Token",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::High,
            "GitHub personal access token or OAuth token",
            r"\b(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82}|gho_[a-zA-Z0-9]{36})\b",
            false,
            false,
        ),
        (
            "SLACK_TOKEN",
            "Slack API Token",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::High,
            "Slack Bot, User, or App token",
            r"\bxox[baprs]-[0-9a-zA-Z]{10,48}\b",
            false,
            false,
        ),
        (
            "OPENAI_KEY",
            "OpenAI API Key",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::High,
            "OpenAI secret API key",
            r"\bsk-[a-zA-Z0-9]{20,}\b",
            false,
            false,
        ),
        (
            "PRIVATE_KEY",
            "Cryptographic Private Key",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::Critical,
            "PEM/OpenSSH encoded private key header",
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
            false,
            false,
        ),
        (
            "JWT_TOKEN",
            "JWT Bearer Token",
            Category::CloudKeys,
            "Cloud & API Keys",
            Severity::Medium,
            "Raw JSON Web Token header and payload",
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            false,
            false,
        ),
        (
            "CREDIT_CARD",
            "Payment Card Number",
            Category::PaymentCards,
            "Financial Data",
            Severity::High,
            "Visa, Mastercard, Amex, or Discover card validated via Luhn checksum",
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|2(?:22[1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[0-1][0-9]|720)[0-9]{12}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})(?:[\s-][0-9]{4})*\b",
            true,
            false,
        ),
        (
            "US_SSN",
            "US Social Security Number",
            Category::Pii,
            "PII & Personal Data",
            Severity::High,
            "US Social Security Number (format: XXX-XX-XXXX)",
            r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b",
            false,
            true,
        ),
        (
            "PLAINTEXT_SECRET",
            "Hardcoded Credential / Secret",
            Category::Pii,
            "PII & Personal Data",
            Severity::Medium,
            "Inline plaintext credential assignment (password/api_key)",
            r#"\b(?:password|passwd|api_key|client_secret)\s*[:=]\s*['"]?\S{6,}['"]?\b"#,
            false,
            false,
        ),
    ];

    definitions
        .into_iter()
        .map(
            |(
                id,
                name,
                category,
                category_label,
                severity,
                description,
                pattern,
                validate_luhn,
                validate_ssn,
            )| {
                Regex::new(pattern)
                    .map(|regex| Rule {
                        id: id.into(),
                        name: name.into(),
                        category,
                        category_label,
                        severity,
                        description: description.into(),
                        regex,
                        validate_luhn,
                        validate_ssn,
                    })
                    .map_err(|error| ConfigError {
                        rule_id: id.into(),
                        message: error.to_string(),
                    })
            },
        )
        .collect()
}

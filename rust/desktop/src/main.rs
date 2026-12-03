use std::{sync::mpsc, thread};

use eframe::egui;
use pulse_core::account::{LocalAccount, VerifiedContact};
use pulse_core::atproto::resolve_handle;
use pulse_core::dlp::{Config, CustomRule, Engine, Mode, ScanResult, Severity};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        persist_window: true,
        ..Default::default()
    };
    eframe::run_native(
        "Pulse",
        options,
        Box::new(|creation_context| {
            let mut app = PulseDesktop::default();
            if let Some(storage) = creation_context.storage {
                if let Some(config) = eframe::get_value(storage, "dlp_config") {
                    app.config = config;
                }
            }
            Ok(Box::new(app))
        }),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Chats,
    DataProtection,
    IdentityDiscovery,
    Account,
    Contacts,
    Settings,
}

struct PulseDesktop {
    page: Page,
    draft: String,
    redacted_preview: String,
    config: Config,
    last_scan: Option<ScanResult>,
    config_error: Option<String>,
    discovery_opted_in: bool,
    handle_input: String,
    lookup: Option<mpsc::Receiver<Result<String, String>>>,
    lookup_result: Option<Result<String, String>>,
    account: Option<LocalAccount>,
    account_task: Option<mpsc::Receiver<Result<LocalAccount, String>>>,
    account_error: Option<String>,
    usid_input: String,
    contacts: Vec<VerifiedContact>,
    contact_alias: String,
    contact_usid: String,
    contact_identity_key: String,
    contact_fingerprint: Option<String>,
    contact_confirmation: String,
    contact_compared_out_of_band: bool,
    contact_error: Option<String>,
}

impl Default for PulseDesktop {
    fn default() -> Self {
        let (account, account_error) = match LocalAccount::open_active() {
            Ok(account) => (account, None),
            Err(error) => (None, Some(error.to_string())),
        };
        let contacts = account
            .as_ref()
            .and_then(|account| account.verified_contacts().ok())
            .unwrap_or_default();
        Self {
            page: Page::Chats,
            draft: String::new(),
            redacted_preview: String::new(),
            config: Config::default(),
            last_scan: None,
            config_error: None,
            discovery_opted_in: false,
            handle_input: String::new(),
            lookup: None,
            lookup_result: None,
            account,
            account_task: None,
            account_error,
            usid_input: String::new(),
            contacts,
            contact_alias: String::new(),
            contact_usid: String::new(),
            contact_identity_key: String::new(),
            contact_fingerprint: None,
            contact_confirmation: String::new(),
            contact_compared_out_of_band: false,
            contact_error: None,
        }
    }
}

impl eframe::App for PulseDesktop {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let completed_lookup = match self.lookup.as_ref().map(mpsc::Receiver::try_recv) {
            Some(Ok(result)) => Some(result),
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                Some(Err("Handle lookup stopped unexpectedly.".into()))
            }
            _ => None,
        };
        if let Some(result) = completed_lookup {
            self.lookup_result = Some(result);
            self.lookup = None;
        }
        let completed_account =
            self.account_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Account operation stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_account {
            self.account_task = None;
            match result {
                Ok(account) => {
                    self.contacts = account.verified_contacts().unwrap_or_default();
                    self.account = Some(account);
                    self.account_error = None;
                    self.usid_input.clear();
                }
                Err(error) => self.account_error = Some(error),
            }
        }
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.heading("Pulse");
                ui.separator();
                ui.label("Local preview");
                ui.colored_label(egui::Color32::YELLOW, "Messaging is not enabled yet");
            });
            ui.separator();

            let mut selected_page = self.page;
            ui.columns(2, |columns| {
                columns[0].set_width(190.0);
                columns[0].vertical(|ui| {
                    ui.add_space(8.0);
                    ui.selectable_value(&mut selected_page, Page::Chats, "Chats");
                    ui.selectable_value(
                        &mut selected_page,
                        Page::DataProtection,
                        "Data protection",
                    );
                    ui.selectable_value(
                        &mut selected_page,
                        Page::IdentityDiscovery,
                        "AT Protocol lookup",
                    );
                    ui.selectable_value(&mut selected_page, Page::Account, "Local account");
                    ui.selectable_value(&mut selected_page, Page::Contacts, "Contacts");
                    ui.selectable_value(&mut selected_page, Page::Settings, "Settings");
                });

                columns[1].vertical(|ui| match selected_page {
                    Page::Chats => self.show_chats(ui),
                    Page::DataProtection => self.show_data_protection(ui),
                    Page::IdentityDiscovery => self.show_identity_discovery(ui),
                    Page::Account => self.show_account(ui),
                    Page::Contacts => self.show_contacts(ui),
                    Page::Settings => self.show_settings(ui),
                });
            });
            self.page = selected_page;
        });
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, "dlp_config", &self.config);
    }
}

impl PulseDesktop {
    fn show_account(&mut self, ui: &mut egui::Ui) {
        ui.heading("Local account");
        ui.label("Your private USID stays on this device. The encrypted vault key is held in the OS credential store.");
        ui.label(
            "Creating or opening an account does not register it with a relay or publish keys.",
        );
        ui.add_space(12.0);

        if let Some(account) = &self.account {
            ui.strong("Account ready on this device");
            ui.horizontal(|ui| {
                ui.label("Private USID");
                ui.monospace(account.usid());
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(account.usid().to_owned());
                }
            });
            ui.label(format!("Relay route: {}", account.hashed_usid()));
            ui.label(format!(
                "Device {} · {} one-time pre-keys stored locally",
                account.public_bundle().device_id,
                account.public_bundle().one_time_pre_keys.len()
            ));
            ui.label("Share your USID only with people you intend to contact. Contacts, key publication, and messaging are not available yet.");
        } else {
            let pending = self.account_task.is_some();
            ui.label("Create a new encrypted local profile or restore one with its private USID.");
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !pending,
                        egui::Button::new(if pending {
                            "Working…"
                        } else {
                            "Create local account"
                        }),
                    )
                    .clicked()
                {
                    let (sender, receiver) = mpsc::channel();
                    self.account_task = Some(receiver);
                    thread::spawn(move || {
                        let result = LocalAccount::create().map_err(|error| error.to_string());
                        let _ = sender.send(result);
                    });
                }
            });
            ui.add_space(8.0);
            ui.label("Restore an existing local vault");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.usid_input);
                if ui
                    .add_enabled(
                        !pending && !self.usid_input.is_empty(),
                        egui::Button::new("Open"),
                    )
                    .clicked()
                {
                    let usid = self.usid_input.clone();
                    let (sender, receiver) = mpsc::channel();
                    self.account_task = Some(receiver);
                    thread::spawn(move || {
                        let result = LocalAccount::open(&usid)
                            .and_then(|account| account.activate().map(|()| account))
                            .map_err(|error| error.to_string());
                        let _ = sender.send(result);
                    });
                }
            });
        }

        if let Some(error) = &self.account_error {
            ui.add_space(8.0);
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
    }

    fn show_identity_discovery(&mut self, ui: &mut egui::Ui) {
        ui.heading("AT Protocol handle lookup");
        ui.label("Read-only lookup through the public Bluesky identity service. It sees your IP address and the handle; no Pulse ID or relay address is sent.");
        ui.label("The result is a public DID hint, not proof of a messaging key or peer identity.");
        ui.add_space(8.0);
        ui.checkbox(
            &mut self.discovery_opted_in,
            "Allow a public handle lookup for this session",
        );
        ui.horizontal(|ui| {
            ui.label("Handle");
            ui.text_edit_singleline(&mut self.handle_input);
            let pending = self.lookup.is_some();
            if ui
                .add_enabled(
                    self.discovery_opted_in && !pending,
                    egui::Button::new(if pending { "Looking up…" } else { "Resolve" }),
                )
                .clicked()
            {
                let handle = self.handle_input.clone();
                let (sender, receiver) = mpsc::channel();
                self.lookup = Some(receiver);
                self.lookup_result = None;
                thread::spawn(move || {
                    let result = resolve_handle(&handle).map_err(|error| error.to_string());
                    let _ = sender.send(result);
                });
            }
        });
        if let Some(result) = &self.lookup_result {
            ui.add_space(8.0);
            match result {
                Ok(did) => {
                    ui.strong("Resolved public DID");
                    ui.monospace(did);
                }
                Err(error) => {
                    ui.colored_label(egui::Color32::LIGHT_RED, error);
                }
            }
        }
        ui.add_space(8.0);
        ui.label("Lookup is off when this page opens. This client does not publish records or connect a DID to your Pulse identity.");
    }

    fn show_contacts(&mut self, ui: &mut egui::Ui) {
        ui.heading("Verified contacts");
        ui.label("Contacts are encrypted in this device's account vault. No relay lookup or message sending is connected.");
        ui.add_space(8.0);
        if self.account.is_none() {
            ui.colored_label(
                egui::Color32::YELLOW,
                "Create or open a local account before adding a contact.",
            );
            return;
        }
        if self.contacts.is_empty() {
            ui.label("No verified contacts yet.");
        } else {
            for contact in &self.contacts {
                ui.group(|ui| {
                    ui.strong(&contact.alias);
                    ui.label(format!(
                        "Route {} · device {}",
                        contact.hashed_usid, contact.device_id
                    ));
                    ui.monospace(&contact.safety_number);
                });
            }
        }

        ui.add_space(12.0);
        ui.heading("Add a contact by shared identity");
        ui.label("Exchange the peer's private USID and identity public key directly. Never use a DID or relay lookup as a trust anchor.");
        ui.horizontal(|ui| {
            ui.label("Contact name");
            ui.text_edit_singleline(&mut self.contact_alias);
        });
        ui.horizontal(|ui| {
            ui.label("Peer USID");
            ui.text_edit_singleline(&mut self.contact_usid);
        });
        ui.horizontal(|ui| {
            ui.label("Identity public key (hex)");
            ui.text_edit_singleline(&mut self.contact_identity_key);
        });
        if ui.button("Compute safety number").clicked() {
            self.contact_fingerprint = None;
            self.contact_confirmation.clear();
            self.contact_compared_out_of_band = false;
            self.contact_error = None;
            let result = hex::decode(self.contact_identity_key.trim())
                .map_err(|_| "Identity key must be hexadecimal.".to_owned())
                .and_then(|identity_key| {
                    self.account
                        .as_ref()
                        .expect("account checked above")
                        .contact_safety_number(&self.contact_usid, 1, &identity_key)
                        .map_err(|error| error.to_string())
                });
            match result {
                Ok(fingerprint) => self.contact_fingerprint = Some(fingerprint),
                Err(error) => self.contact_error = Some(error),
            }
        }
        if let Some(fingerprint) = self.contact_fingerprint.clone() {
            ui.add_space(8.0);
            ui.label("Compare this complete safety number with your contact over a trusted, separate channel before proceeding.");
            ui.monospace(&fingerprint);
            ui.checkbox(
                &mut self.contact_compared_out_of_band,
                "I compared the full safety number with this contact out of band",
            );
            ui.horizontal(|ui| {
                ui.label("Confirmed number");
                ui.text_edit_singleline(&mut self.contact_confirmation);
            });
            if ui
                .add_enabled(
                    self.contact_compared_out_of_band
                        && self.contact_confirmation.trim() == fingerprint,
                    egui::Button::new("Trust and save contact"),
                )
                .clicked()
            {
                let result = hex::decode(self.contact_identity_key.trim())
                    .map_err(|_| "Identity key must be hexadecimal.".to_owned())
                    .and_then(|identity_key| {
                        self.account
                            .as_ref()
                            .expect("account checked above")
                            .trust_contact(
                                &self.contact_alias,
                                &self.contact_usid,
                                1,
                                &identity_key,
                                &self.contact_confirmation,
                            )
                            .map_err(|error| error.to_string())
                    });
                match result {
                    Ok(contact) => {
                        if let Some(existing) = self.contacts.iter_mut().find(|existing| {
                            existing.hashed_usid == contact.hashed_usid
                                && existing.device_id == contact.device_id
                        }) {
                            *existing = contact;
                        } else {
                            self.contacts.push(contact);
                        }
                        self.contact_alias.clear();
                        self.contact_usid.clear();
                        self.contact_identity_key.clear();
                        self.contact_fingerprint = None;
                        self.contact_confirmation.clear();
                        self.contact_compared_out_of_band = false;
                        self.contact_error = None;
                    }
                    Err(error) => self.contact_error = Some(error),
                }
            }
        }
        if let Some(error) = &self.contact_error {
            ui.add_space(8.0);
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
    }

    fn show_chats(&mut self, ui: &mut egui::Ui) {
        ui.heading("Chats");
        ui.add_space(12.0);
        ui.label("No account is connected.");
        ui.label("Encrypted messaging and file transfer are not available in this build.");
        ui.add_space(16.0);
        ui.label("Open Data protection to inspect a draft locally. Draft text stays in this process and is not sent.");
        if ui.button("Inspect a draft").clicked() {
            self.page = Page::DataProtection;
        }
    }

    fn show_data_protection(&mut self, ui: &mut egui::Ui) {
        ui.heading("Data protection");
        ui.label(
            "Inspect draft text locally before sending. This preview does not transmit or save it.",
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.config.cloud_keys, "Cloud keys");
            ui.checkbox(&mut self.config.payment_cards, "Payment cards");
            ui.checkbox(&mut self.config.pii, "Personal data");
            ui.checkbox(&mut self.config.enabled, "Enable scanning");
        });

        egui::ComboBox::from_label("Policy")
            .selected_text(mode_name(self.config.mode))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.config.mode, Mode::Block, "Block");
                ui.selectable_value(&mut self.config.mode, Mode::Warn, "Warn");
                ui.selectable_value(&mut self.config.mode, Mode::Redact, "Redact");
            });

        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.draft)
                .hint_text("Write or paste a draft for local inspection")
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );

        if ui.button("Inspect draft").clicked() {
            match Engine::new(self.config.clone()) {
                Ok(engine) => {
                    let scan = engine.scan(&self.draft);
                    self.redacted_preview = scan.redacted_text.clone();
                    self.last_scan = Some(scan);
                    self.config_error = None;
                }
                Err(error) => {
                    self.last_scan = None;
                    self.redacted_preview.clear();
                    self.config_error = Some(error.to_string());
                }
            }
        }

        if let Some(error) = &self.config_error {
            ui.colored_label(egui::Color32::LIGHT_RED, format!("Rule error: {error}"));
        }

        ui.add_space(16.0);
        ui.heading("Custom rules");
        ui.label("Patterns use Rust regex syntax. Invalid patterns are rejected when you inspect a draft.");
        let mut remove_rule = None;
        for (index, rule) in self.config.custom_rules.iter_mut().enumerate() {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut rule.enabled, "Enabled");
                    ui.text_edit_singleline(&mut rule.name);
                    if ui.small_button("Remove").clicked() {
                        remove_rule = Some(index);
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Pattern");
                    ui.text_edit_singleline(&mut rule.pattern);
                    egui::ComboBox::from_id_salt(("severity", index))
                        .selected_text(severity_name(rule.severity))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut rule.severity, Severity::Medium, "Medium");
                            ui.selectable_value(&mut rule.severity, Severity::High, "High");
                            ui.selectable_value(&mut rule.severity, Severity::Critical, "Critical");
                        });
                });
            });
        }
        if let Some(index) = remove_rule {
            self.config.custom_rules.remove(index);
        }
        if ui.button("Add custom rule").clicked() {
            let index = self.config.custom_rules.len() + 1;
            self.config.custom_rules.push(CustomRule {
                id: format!("CUSTOM-{index}"),
                name: format!("Custom rule {index}"),
                pattern: String::new(),
                severity: Severity::High,
                enabled: true,
            });
        }

        if let Some(scan) = &self.last_scan {
            ui.add_space(12.0);
            if scan.has_violation {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("{} finding(s)", scan.violations.len()),
                );
                for finding in &scan.violations {
                    ui.group(|ui| {
                        ui.strong(&finding.rule_name);
                        ui.label(format!(
                            "{} · {}",
                            finding.category_label,
                            severity_name(finding.severity)
                        ));
                        ui.label(format!("Masked match: {}", finding.masked_snippet));
                        ui.label(&finding.description);
                    });
                }
                ui.label("The scan result contains plaintext matches in memory only. They are not written to an audit log.");
                ui.label("Redacted preview:");
                ui.add(
                    egui::TextEdit::multiline(&mut self.redacted_preview)
                        .interactive(false)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY),
                );
            } else {
                ui.colored_label(
                    egui::Color32::LIGHT_GREEN,
                    "No enabled rule matched this draft.",
                );
            }
        }
    }

    fn show_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.label("DLP preferences and custom rules are stored in the desktop app settings. Draft text is not saved.");
        ui.label("The local account vault uses OS credential storage. Verified contacts are local only; relay registration and messaging are not available yet.");
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Block => "Block",
        Mode::Warn => "Warn",
        Mode::Redact => "Redact",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    severity.as_str()
}

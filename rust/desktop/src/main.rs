use std::{sync::mpsc, thread};

use eframe::egui;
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
}

impl Default for PulseDesktop {
    fn default() -> Self {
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
                    ui.selectable_value(&mut selected_page, Page::Settings, "Settings");
                });

                columns[1].vertical(|ui| match selected_page {
                    Page::Chats => self.show_chats(ui),
                    Page::DataProtection => self.show_data_protection(ui),
                    Page::IdentityDiscovery => self.show_identity_discovery(ui),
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

    fn show_chats(&mut self, ui: &mut egui::Ui) {
        ui.heading("Chats");
        ui.add_space(12.0);
        ui.label("No account is connected.");
        ui.label("Account registration, contacts, encrypted messaging, and file transfer are not available in this build.");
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
        ui.label("Account, relay, secure storage, and identity settings are unavailable until their protocol implementations are ready.");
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

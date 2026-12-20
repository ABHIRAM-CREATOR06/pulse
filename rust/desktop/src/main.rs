use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use eframe::egui;
#[path = "../../../pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/rust/pulse_theme.rs"]
mod pulse_theme;
mod visuals;
use pulse_core::account::{LocalAccount, PublicDeviceBundle, VerifiedContact};
use pulse_core::atproto::resolve_handle;
use pulse_core::dlp::{Config, CustomRule, Engine, Mode, ScanResult, Severity};
use pulse_core::messaging::{ChatMessage, EncryptedEnvelope, MessageDirection};
use pulse_core::relay_client::{RelayClient, RelaySession};
use zeroize::Zeroizing;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 640.0]),
        persist_window: true,
        ..Default::default()
    };
    eframe::run_native(
        "Pulse",
        options,
        Box::new(|creation_context| {
            pulse_theme::install_fonts(&creation_context.egui_ctx);
            let mut app = PulseDesktop::default();
            if let Some(storage) = creation_context.storage {
                if let Some(config) = eframe::get_value(storage, "dlp_config") {
                    app.config = config;
                }
                if let Some(url) = eframe::get_value(storage, "relay_url") {
                    app.relay_url = url;
                }
                if let Some(dark_theme) = eframe::get_value(storage, "dark_theme") {
                    app.dark_theme = dark_theme;
                }
                if let Some(scale) = eframe::get_value::<f32>(storage, "interface_scale") {
                    app.interface_scale = supported_interface_scale(scale);
                }
            }
            pulse_theme::apply_interface_scale(&creation_context.egui_ctx, app.interface_scale);
            pulse_theme::apply(&creation_context.egui_ctx, app.dark_theme);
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

const INTERFACE_SCALES: [f32; 4] = [0.9, 1.0, 1.15, 1.3];

fn supported_interface_scale(scale: f32) -> f32 {
    INTERFACE_SCALES
        .into_iter()
        .find(|value| (*value - scale).abs() < 0.001)
        .unwrap_or(pulse_theme::DEFAULT_INTERFACE_SCALE)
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
    relay_url: String,
    dark_theme: bool,
    interface_scale: f32,
    relay_session: Option<RelaySession>,
    relay_renew_at: Option<Instant>,
    relay_task: Option<mpsc::Receiver<RelayTaskOutput>>,
    relay_error: Option<String>,
    relay_key_task: Option<mpsc::Receiver<Result<(), String>>>,
    relay_refill_task: Option<mpsc::Receiver<Result<usize, String>>>,
    relay_rotation_task: Option<mpsc::Receiver<Result<(LocalAccount, Result<(), String>), String>>>,
    relay_send_task: Option<mpsc::Receiver<Result<i64, String>>>,
    relay_send_status: Option<String>,
    relay_inbox_task: Option<mpsc::Receiver<Result<InboxOutcome, String>>>,
    relay_inbox_status: Option<String>,
    relay_discard_task: Option<mpsc::Receiver<Result<i64, String>>>,
    relay_discard_status: Option<String>,
    inbox_pending_messages: Vec<PendingInboxMessage>,
    usid_input: String,
    contacts: Vec<VerifiedContact>,
    contact_alias: String,
    contact_usid: String,
    contact_identity_key: String,
    contact_fingerprint: Option<String>,
    contact_confirmation: String,
    contact_compared_out_of_band: bool,
    contact_error: Option<String>,
    bundle_input: String,
    peer_bundle: Option<PublicDeviceBundle>,
    bundle_error: Option<String>,
    session_status: Option<String>,
    chat_contact_route: Option<String>,
    chat_draft: String,
    chat_scan: Option<ScanResult>,
    chat_scan_draft: Option<String>,
    chat_scan_config: Option<String>,
    chat_warn_confirmed: bool,
    chat_error: Option<String>,
    chat_outgoing_json: Option<String>,
    chat_incoming_json: String,
    chat_incoming_plaintext: Option<String>,
    chat_history: Vec<ChatMessage>,
    chat_history_route: Option<String>,
}

enum RelayTaskOutput {
    Login(Result<(RelaySession, LocalAccount, Option<String>), String>),
    Renew(Result<(RelaySession, LocalAccount, Option<String>), String>),
    Logout(Result<(), (RelaySession, String)>),
}

struct InboxOutcome {
    peer_route: String,
    history: Vec<ChatMessage>,
    delivered: usize,
    pending: Vec<PendingInboxMessage>,
}

#[derive(Clone)]
struct PendingInboxMessage {
    delivery_id: i64,
    sender_route: String,
    sender_device: u32,
    reason: &'static str,
}

impl Default for PulseDesktop {
    fn default() -> Self {
        let (account, account_error) = match LocalAccount::open_active() {
            Ok(account) => (account, None),
            Err(error) => (None, Some(error.to_string())),
        };
        let mut contact_load_error = None;
        let contacts = match account.as_ref() {
            Some(account) => match account.verified_contacts() {
                Ok(contacts) => contacts,
                Err(error) => {
                    contact_load_error = Some(error.to_string());
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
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
            relay_url: "http://127.0.0.1:3000".to_owned(),
            dark_theme: true,
            interface_scale: pulse_theme::DEFAULT_INTERFACE_SCALE,
            relay_session: None,
            relay_renew_at: None,
            relay_task: None,
            relay_error: None,
            relay_key_task: None,
            relay_refill_task: None,
            relay_rotation_task: None,
            relay_send_task: None,
            relay_send_status: None,
            relay_inbox_task: None,
            relay_inbox_status: None,
            relay_discard_task: None,
            relay_discard_status: None,
            inbox_pending_messages: Vec::new(),
            usid_input: String::new(),
            contacts,
            contact_alias: String::new(),
            contact_usid: String::new(),
            contact_identity_key: String::new(),
            contact_fingerprint: None,
            contact_confirmation: String::new(),
            contact_compared_out_of_band: false,
            contact_error: contact_load_error,
            bundle_input: String::new(),
            peer_bundle: None,
            bundle_error: None,
            session_status: None,
            chat_contact_route: None,
            chat_draft: String::new(),
            chat_scan: None,
            chat_scan_draft: None,
            chat_scan_config: None,
            chat_warn_confirmed: false,
            chat_error: None,
            chat_outgoing_json: None,
            chat_incoming_json: String::new(),
            chat_incoming_plaintext: None,
            chat_history: Vec::new(),
            chat_history_route: None,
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
                    if self
                        .relay_session
                        .as_ref()
                        .is_some_and(|session| session.route_id() != account.hashed_usid())
                    {
                        self.relay_session = None;
                        self.relay_renew_at = None;
                    }
                    self.chat_history.clear();
                    self.chat_history_route = None;
                    self.chat_draft.clear();
                    self.chat_scan = None;
                    self.chat_outgoing_json = None;
                    self.chat_incoming_plaintext = None;
                    self.chat_incoming_json.clear();
                    self.inbox_pending_messages.clear();
                    match account.verified_contacts() {
                        Ok(contacts) => {
                            self.contacts = contacts;
                            self.account_error = None;
                            self.contact_error = None;
                        }
                        Err(error) => {
                            self.contacts.clear();
                            self.account_error = Some(error.to_string());
                            self.contact_error = self.account_error.clone();
                        }
                    }
                    self.account = Some(account);
                    self.usid_input.clear();
                }
                Err(error) => self.account_error = Some(error),
            }
        }
        let completed_relay =
            self.relay_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => Some(RelayTaskOutput::Login(Err(
                        "Relay operation stopped unexpectedly.".into(),
                    ))),
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_relay {
            self.relay_task = None;
            match result {
                RelayTaskOutput::Login(Ok((session, account, key_status))) => {
                    if account.hashed_usid() == session.route_id()
                        && self
                            .account
                            .as_ref()
                            .is_some_and(|current| current.hashed_usid() == account.hashed_usid())
                    {
                        self.account = Some(account);
                        self.relay_session = Some(session);
                        self.relay_renew_at = Some(Instant::now() + Duration::from_secs(10 * 60));
                        self.relay_error = None;
                        self.session_status = key_status;
                    } else {
                        self.relay_session = None;
                        self.relay_renew_at = None;
                        self.relay_error =
                            Some("The local account changed during relay sign-in.".into());
                    }
                }
                RelayTaskOutput::Login(Err(error)) => self.relay_error = Some(error),
                RelayTaskOutput::Renew(Ok((session, account, key_status))) => {
                    if self
                        .account
                        .as_ref()
                        .is_some_and(|current| current.hashed_usid() == account.hashed_usid())
                        && account.hashed_usid() == session.route_id()
                    {
                        self.account = Some(account);
                        self.relay_session = Some(session);
                        self.relay_renew_at = Some(Instant::now() + Duration::from_secs(10 * 60));
                        self.session_status = key_status;
                        self.relay_error = None;
                    } else {
                        self.relay_session = None;
                        self.relay_renew_at = None;
                    }
                }
                RelayTaskOutput::Renew(Err(error)) => {
                    self.relay_renew_at = Some(Instant::now() + Duration::from_secs(30));
                    self.relay_error = Some(format!("Relay session renewal will retry: {error}"));
                }
                RelayTaskOutput::Logout(Ok(())) => {
                    self.relay_session = None;
                    self.relay_renew_at = None;
                    self.relay_error = None;
                }
                RelayTaskOutput::Logout(Err((session, error))) => {
                    self.relay_session = Some(session);
                    self.relay_renew_at = Some(Instant::now() + Duration::from_secs(10 * 60));
                    self.relay_error = Some(error);
                }
            }
        }
        if self.relay_task.is_none()
            && self
                .relay_renew_at
                .is_some_and(|deadline| Instant::now() >= deadline)
            && let (Some(session), Some(account)) =
                (self.relay_session.clone(), self.account.as_ref())
        {
            if account.hashed_usid() == session.route_id() {
                let account_usid = account.usid().to_owned();
                let relay_url = self.relay_url.trim().to_owned();
                let (sender, receiver) = mpsc::channel();
                self.relay_task = Some(receiver);
                thread::spawn(move || {
                    let result = RelayClient::new(&relay_url)
                        .map_err(|error| error.to_string())
                        .and_then(|client| {
                            let mut account = LocalAccount::open(&account_usid)
                                .map_err(|error| error.to_string())?;
                            let mut session = session.clone();
                            if let Err(renew_error) = client.renew_session(&mut session) {
                                session = client.login(&account).map_err(|login_error| {
                                    format!(
                                        "renewal failed ({renew_error}); sign-in retry failed ({login_error})"
                                    )
                                })?;
                            }
                            let key_status = maintain_account_keys(&client, &session, &mut account);
                            Ok((session, account, key_status))
                        });
                    let _ = sender.send(RelayTaskOutput::Renew(result));
                });
            } else {
                self.relay_session = None;
                self.relay_renew_at = None;
            }
        }
        let completed_key =
            self.relay_key_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Relay pre-key operation stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_key {
            self.relay_key_task = None;
            self.session_status = Some(match result {
                Ok(()) => {
                    "Verified relay pre-keys loaded and encrypted session established.".into()
                }
                Err(error) => format!("Relay session setup failed: {error}"),
            });
        }
        let completed_refill = self
            .relay_refill_task
            .as_ref()
            .and_then(|receiver| match receiver.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("Pre-key refill stopped unexpectedly.".into()))
                }
                Err(mpsc::TryRecvError::Empty) => None,
            });
        if let Some(result) = completed_refill {
            self.relay_refill_task = None;
            self.session_status = Some(match result {
                Ok(0) => "Relay one-time pre-keys are already topped up.".into(),
                Ok(count) => format!("Published {count} fresh one-time pre-keys to the relay."),
                Err(error) => format!("Could not replenish relay pre-keys: {error}"),
            });
        }
        let completed_rotation =
            self.relay_rotation_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Signed pre-key rotation stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_rotation {
            self.relay_rotation_task = None;
            match result {
                Ok((account, Ok(()))) => {
                    self.account = Some(account);
                    self.session_status =
                        Some("Signed EC and Kyber pre-keys rotated and published.".into());
                }
                Ok((account, Err(error))) => {
                    self.account = Some(account);
                    self.session_status = Some(format!(
                        "Rotated keys are saved locally and will remain retryable. Relay publish: {error}"
                    ));
                }
                Err(error) => self.session_status = Some(error),
            }
        }
        let completed_send =
            self.relay_send_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Relay send stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_send {
            self.relay_send_task = None;
            self.relay_send_status = Some(match result {
                Ok(_) => "Encrypted message queued for delivery.".into(),
                Err(error) => format!("Could not send message: {error}"),
            });
        }
        let completed_inbox =
            self.relay_inbox_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Relay inbox check stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_inbox {
            self.relay_inbox_task = None;
            self.relay_inbox_status = Some(match result {
                Ok(outcome) => {
                    if self.chat_history_route.as_deref() == Some(outcome.peer_route.as_str()) {
                        self.chat_history = outcome.history;
                    }
                    let pending = outcome.pending.len();
                    self.inbox_pending_messages = outcome.pending;
                    format!(
                        "Inbox checked: {} delivered, {} still pending.",
                        outcome.delivered, pending
                    )
                }
                Err(error) => format!("Could not check inbox: {error}"),
            });
        }
        let completed_discard =
            self.relay_discard_task
                .as_ref()
                .and_then(|receiver| match receiver.try_recv() {
                    Ok(result) => Some(result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Mailbox discard stopped unexpectedly.".into()))
                    }
                    Err(mpsc::TryRecvError::Empty) => None,
                });
        if let Some(result) = completed_discard {
            self.relay_discard_task = None;
            self.relay_discard_status = Some(match result {
                Ok(delivery_id) => {
                    self.inbox_pending_messages
                        .retain(|message| message.delivery_id != delivery_id);
                    "Pending mailbox message discarded.".into()
                }
                Err(error) => format!("Could not discard mailbox message: {error}"),
            });
        }
        if self.lookup.is_some()
            || self.account_task.is_some()
            || self.relay_task.is_some()
            || self.relay_key_task.is_some()
            || self.relay_refill_task.is_some()
            || self.relay_rotation_task.is_some()
            || self.relay_send_task.is_some()
            || self.relay_inbox_task.is_some()
            || self.relay_discard_task.is_some()
        {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        egui::CentralPanel::default().show(ui, |ui| {
            egui::Panel::top("pulse-header")
                .show_separator_line(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Pulse")
                                .font(pulse_theme::semibold(pulse_theme::WORDMARK)),
                        );
                        ui.label(
                            egui::RichText::new("BY HALONYX")
                                .size(pulse_theme::LABEL)
                                .color(visuals::text_color(ui, true)),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            egui::Frame::new()
                                .fill(pulse_theme::LIME)
                                .corner_radius(egui::CornerRadius::same(4))
                                .inner_margin(egui::Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("EXPERIMENTAL")
                                            .color(pulse_theme::INK)
                                            .size(pulse_theme::LABEL),
                                    );
                                });
                            ui.label(if self.account.is_some() {
                                "Local account ready"
                            } else {
                                "Set up a local account"
                            });
                        });
                    });
                    ui.separator();
                });

            let mut selected_page = self.page;
            egui::Panel::left("pulse-navigation")
                .exact_size(pulse_theme::SIDEBAR)
                .resizable(false)
                .show_separator_line(true)
                .show(ui, |ui| {
                    ui.scope_builder(
                        egui::UiBuilder::new()
                            .accessibility_role(egui::Role::Navigation)
                            .accessibility_label("Workspace"),
                        |ui| {
                            egui::Frame::new()
                                .fill(if ui.visuals().dark_mode {
                                    pulse_theme::INK_RAISED
                                } else {
                                    pulse_theme::WHITE
                                })
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(egui::Margin::same(pulse_theme::SPACE_3 as i8))
                                .show(ui, |ui| {
                                    let available = ui.available_size();
                                    egui::ScrollArea::vertical()
                                        .max_height(
                                            (available.y
                                                - pulse_theme::TARGET
                                                - pulse_theme::SPACE_4)
                                                .max(0.0),
                                        )
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            for (section, items) in [
                                                (
                                                    "WORKSPACE",
                                                    &[
                                                        (
                                                            Page::Chats,
                                                            "Chats",
                                                            visuals::Icon::Chats,
                                                        ),
                                                        (
                                                            Page::Contacts,
                                                            "Contacts",
                                                            visuals::Icon::Contacts,
                                                        ),
                                                        (
                                                            Page::Account,
                                                            "Local account",
                                                            visuals::Icon::Account,
                                                        ),
                                                    ][..],
                                                ),
                                                (
                                                    "TOOLS",
                                                    &[
                                                        (
                                                            Page::DataProtection,
                                                            "Data protection",
                                                            visuals::Icon::Protection,
                                                        ),
                                                        (
                                                            Page::IdentityDiscovery,
                                                            "AT Protocol lookup",
                                                            visuals::Icon::Lookup,
                                                        ),
                                                    ][..],
                                                ),
                                                (
                                                    "PREFERENCES",
                                                    &[(
                                                        Page::Settings,
                                                        "Settings",
                                                        visuals::Icon::Settings,
                                                    )][..],
                                                ),
                                            ] {
                                                visuals::section_label(ui, section);
                                                for &(page, label, icon) in items {
                                                    if visuals::nav_item(
                                                        ui,
                                                        label,
                                                        icon,
                                                        selected_page == page,
                                                    )
                                                    .clicked()
                                                    {
                                                        selected_page = page;
                                                    }
                                                }
                                            }
                                        });
                                    visuals::account_footer(ui, self.account.is_some());
                                    ui.set_min_size(available);
                                });
                        },
                    );
                });

            self.page = selected_page;
            egui::CentralPanel::default().show(ui, |ui| {
                let content_fill = if self.dark_theme {
                    pulse_theme::INK_RAISED
                } else {
                    pulse_theme::WHITE
                };
                egui::Frame::new()
                    .fill(content_fill)
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(pulse_theme::SPACE_8 as i8))
                    .show(ui, |ui| {
                        let available_size = ui.available_size();
                        ui.scope_builder(
                            egui::UiBuilder::new()
                                .layout(egui::Layout::top_down(egui::Align::Min))
                                .accessibility_role(egui::Role::Main)
                                .accessibility_label("Main content"),
                            |ui| match selected_page {
                                Page::Chats => self.show_chats(ui),
                                Page::DataProtection => {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| self.show_data_protection(ui));
                                }
                                Page::IdentityDiscovery => {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| self.show_identity_discovery(ui));
                                }
                                Page::Account => {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| self.show_account(ui));
                                }
                                Page::Contacts => {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| self.show_contacts(ui));
                                }
                                Page::Settings => {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| self.show_settings(ui));
                                }
                            },
                        );
                        // Expand after laying out children so `available_size()` remains
                        // meaningful to centered empty states and scroll areas.
                        ui.set_min_size(available_size);
                    });
            });
        });
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, "dlp_config", &self.config);
        eframe::set_value(storage, "relay_url", &self.relay_url);
        eframe::set_value(storage, "dark_theme", &self.dark_theme);
        eframe::set_value(storage, "interface_scale", &self.interface_scale);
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
            ui.label("Share your USID and public bundle only with people you intend to contact. One-time pre-keys are excluded from this direct-share bundle.");
            ui.collapsing("Share signed public bundle", |ui| {
                let mut bundle = account.public_bundle().clone();
                bundle.one_time_pre_keys.clear();
                match serde_json::to_string_pretty(&bundle) {
                    Ok(mut bundle_json) => {
                        if ui.button("Copy bundle JSON").clicked() {
                            ui.ctx().copy_text(bundle_json.clone());
                        }
                        ui.add(
                            egui::TextEdit::multiline(&mut bundle_json)
                                .interactive(false)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    Err(error) => {
                        ui.colored_label(egui::Color32::LIGHT_RED, error.to_string());
                    }
                }
                ui.label("The bundle contains public identity and signed pre-key material. Compare its identity key with the safety number in Contacts before trusting it.");
            });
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
        ui.label("Contacts and verification decisions are encrypted in this device's account vault. Relay discovery can supply pre-keys only after the contact identity is already verified.");
        if let Some(error) = &self.contact_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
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
                    if contact.usid.is_empty() {
                        ui.colored_label(egui::Color32::YELLOW, "This contact needs its private USID re-entered before manual message exchange.");
                    }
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
        ui.label("Paste the peer's signed public bundle JSON to prepare an encrypted session. Its identity key is checked against the trusted contact.");
        ui.add(
            egui::TextEdit::multiline(&mut self.bundle_input)
                .hint_text("Public bundle JSON")
                .desired_rows(5)
                .desired_width(f32::INFINITY),
        );
        if ui.button("Load public bundle").clicked() {
            let parsed = serde_json::from_str::<PublicDeviceBundle>(&self.bundle_input)
                .map_err(|error| format!("Bundle JSON is invalid: {error}"))
                .and_then(|bundle| {
                    if bundle.version != 1
                        || bundle.device_id != 1
                        || bundle.hashed_usid
                            != pulse_core::addressing::hashed_usid(&self.contact_usid)
                    {
                        return Err("Bundle version, device, or USID does not match.".into());
                    }
                    Ok(bundle)
                });
            match parsed {
                Ok(bundle) => {
                    self.contact_identity_key = hex::encode(&bundle.identity_key);
                    self.peer_bundle = Some(bundle);
                    self.bundle_error = None;
                    self.contact_fingerprint = None;
                    self.session_status = None;
                }
                Err(error) => {
                    self.peer_bundle = None;
                    self.bundle_error = Some(error);
                }
            }
        }
        if let Some(error) = &self.bundle_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
        if self.peer_bundle.is_some() {
            ui.colored_label(egui::Color32::LIGHT_GREEN, "A public bundle is loaded. It contains no one-time key claim; direct sharing is for manual session setup only.");
        }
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
        let trusted_bundle = self.peer_bundle.clone().and_then(|bundle| {
            self.contacts
                .iter()
                .find(|contact| {
                    contact.hashed_usid == bundle.hashed_usid
                        && contact.device_id == bundle.device_id
                        && contact.identity_key == bundle.identity_key
                })
                .cloned()
                .map(|contact| (contact, bundle))
        });
        if let Some((contact, bundle)) = trusted_bundle {
            ui.add_space(10.0);
            if ui
                .button(format!("Start encrypted session with {}", contact.alias))
                .clicked()
            {
                match self
                    .account
                    .as_ref()
                    .unwrap()
                    .initiate_session(&contact.usid, &bundle)
                {
                    Ok(()) => {
                        self.session_status = Some(format!(
                            "Encrypted session ready for {}. Transport remains manual and no relay is connected.",
                            contact.alias
                        ))
                    }
                    Err(error) => self.session_status = Some(error.to_string()),
                }
            }
        }
        if let Some(status) = &self.session_status {
            ui.label(status);
        }
        if let Some(status) = &self.relay_inbox_status {
            ui.label(status);
        }
    }

    fn show_chats(&mut self, ui: &mut egui::Ui) {
        let connection = if self.relay_session.is_some() {
            "Relay connected"
        } else {
            "Local mode"
        };
        let badge_width = ui.ctx().fonts_mut(|fonts| {
            fonts
                .layout_no_wrap(
                    connection.to_owned(),
                    egui::FontId::proportional(pulse_theme::META),
                    egui::Color32::WHITE,
                )
                .size()
                .x
        }) + pulse_theme::SPACE_3 * 2.0;
        ui.horizontal_top(|ui| {
            let title_width = (ui.available_width() - badge_width - pulse_theme::SPACE_4).max(0.0);
            ui.allocate_ui_with_layout(
                egui::vec2(title_width, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(title_width);
                    visuals::text(
                        ui,
                        "Messages",
                        pulse_theme::semibold(pulse_theme::PAGE_TITLE),
                        visuals::text_color(ui, false),
                        pulse_theme::TITLE_LINE,
                        false,
                    );
                    ui.add_space(pulse_theme::SPACE_1);
                    visuals::text(
                        ui,
                        "End-to-end encrypted conversations with contacts you have verified.",
                        egui::FontId::proportional(pulse_theme::BODY),
                        visuals::text_color(ui, true),
                        pulse_theme::BODY_LINE,
                        false,
                    );
                },
            );
            egui::Frame::new()
                .stroke(egui::Stroke::new(1.0, pulse_theme::SOFT_INK))
                .corner_radius(egui::CornerRadius::same(16))
                .inner_margin(egui::Margin::symmetric(
                    pulse_theme::SPACE_3 as i8,
                    pulse_theme::SPACE_1 as i8,
                ))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(connection)
                            .size(pulse_theme::META)
                            .color(visuals::text_color(ui, true)),
                    );
                });
        });
        ui.add_space(pulse_theme::SPACE_4);
        ui.separator();
        ui.add_space(pulse_theme::SPACE_6);
        let Some(account) = self.account.as_ref() else {
            centered_empty_state(
                ui,
                "Set up your private workspace",
                "Your identity and encrypted history stay on this device. Create a local account to add verified contacts and start messaging.",
                |ui| match visuals::action_row(
                    ui,
                    &[
                        ("Create or open account", visuals::Action::Primary),
                        ("Explore data protection", visuals::Action::Secondary),
                        ("Settings", visuals::Action::Ghost),
                    ],
                ) {
                    Some(0) => self.page = Page::Account,
                    Some(1) => self.page = Page::DataProtection,
                    Some(2) => self.page = Page::Settings,
                    _ => {}
                },
            );
            return;
        };
        if self.contacts.is_empty() {
            centered_empty_state(
                ui,
                "Your conversations start here",
                "Add someone with their Pulse ID or exchange a public key bundle. Compare safety numbers out of band before marking a contact as verified.",
                |ui| match visuals::action_row(
                    ui,
                    &[
                        ("Add a verified contact", visuals::Action::Primary),
                        ("Connect to relay", visuals::Action::Secondary),
                        ("Review privacy tools", visuals::Action::Ghost),
                    ],
                ) {
                    Some(0) => self.page = Page::Contacts,
                    Some(1) => self.page = Page::Settings,
                    Some(2) => self.page = Page::DataProtection,
                    _ => {}
                },
            );
            return;
        }
        let usable_contact_routes: Vec<_> = self
            .contacts
            .iter()
            .filter(|contact| !contact.usid.is_empty())
            .map(|contact| contact.hashed_usid.clone())
            .collect();
        if usable_contact_routes.is_empty() {
            centered_empty_state(
                ui,
                "Restore contact access",
                "Your saved contacts need their private Pulse ID entered again on this device before you can open a conversation.",
                |ui| {
                    if ui.button("Open contacts").clicked() {
                        self.page = Page::Contacts;
                    }
                },
            );
            return;
        }

        let selected_route = self
            .chat_contact_route
            .as_ref()
            .filter(|route| {
                self.contacts
                    .iter()
                    .any(|c| &c.hashed_usid == *route && !c.usid.is_empty())
            })
            .cloned()
            .unwrap_or_else(|| usable_contact_routes[0].clone());
        let mut selected = selected_route.clone();
        let selected_name = self
            .contacts
            .iter()
            .find(|contact| contact.hashed_usid == selected_route)
            .map(|contact| contact.alias.as_str())
            .unwrap_or("Select contact");
        egui::ComboBox::from_label("Contact")
            .selected_text(selected_name)
            .show_ui(ui, |ui| {
                for contact in &self.contacts {
                    if !contact.usid.is_empty() {
                        ui.selectable_value(
                            &mut selected,
                            contact.hashed_usid.clone(),
                            &contact.alias,
                        );
                    }
                }
            });
        if selected != selected_route {
            self.chat_history.clear();
            self.chat_scan = None;
            self.chat_scan_draft = None;
            self.chat_scan_config = None;
            self.chat_draft.clear();
            self.chat_outgoing_json = None;
            self.chat_incoming_plaintext = None;
            self.chat_incoming_json.clear();
        }
        self.chat_contact_route = Some(selected.clone());
        let Some(contact) = self
            .contacts
            .iter()
            .find(|contact| contact.hashed_usid == selected && !contact.usid.is_empty())
            .cloned()
        else {
            return;
        };
        let relay_session = self
            .relay_session
            .as_ref()
            .filter(|session| session.route_id() == account.hashed_usid())
            .cloned();
        if let Some(session) = relay_session.clone() {
            let pending = self.relay_key_task.is_some();
            if ui
                .add_enabled(
                    !pending,
                    egui::Button::new(if pending {
                        "Loading relay pre-keys…"
                    } else {
                        "Load verified pre-keys from relay"
                    }),
                )
                .clicked()
            {
                let relay_url = self.relay_url.trim().to_owned();
                let contact = contact.clone();
                let local_usid = Zeroizing::new(account.usid().to_owned());
                let (sender, receiver) = mpsc::channel();
                self.relay_key_task = Some(receiver);
                self.session_status = None;
                let session_for_keys = session.clone();
                thread::spawn(move || {
                    let result = RelayClient::new(&relay_url)
                        .map_err(|error| error.to_string())
                        .and_then(|client| {
                            let published = client
                                .get_bundle(
                                    &session_for_keys,
                                    &contact.hashed_usid,
                                    contact.device_id,
                                )
                                .map_err(|error| error.to_string())?;
                            if published.identity_key != contact.identity_key {
                                return Err(
                                    "Relay identity does not match the verified contact.".into()
                                );
                            }
                            let claimed = client
                                .claim_bundle(
                                    &session_for_keys,
                                    &contact.hashed_usid,
                                    contact.device_id,
                                )
                                .map_err(|error| error.to_string())?;
                            if claimed.identity_key != contact.identity_key {
                                return Err(
                                    "Claimed identity does not match the verified contact.".into(),
                                );
                            }
                            let account = LocalAccount::open(&local_usid)
                                .map_err(|error| error.to_string())?;
                            account
                                .initiate_session(&contact.usid, &claimed)
                                .map_err(|error| error.to_string())
                        });
                    let _ = sender.send(result);
                });
            }

            let refill_pending = self.relay_refill_task.is_some();
            if ui
                .add_enabled(
                    !refill_pending,
                    egui::Button::new(if refill_pending {
                        "Replenishing one-time keys…"
                    } else {
                        "Replenish relay one-time keys"
                    }),
                )
                .clicked()
            {
                let relay_url = self.relay_url.trim().to_owned();
                let local_usid = Zeroizing::new(account.usid().to_owned());
                let session_for_refill = session.clone();
                let (sender, receiver) = mpsc::channel();
                self.relay_refill_task = Some(receiver);
                self.session_status = None;
                thread::spawn(move || {
                    let result = RelayClient::new(&relay_url)
                        .map_err(|error| error.to_string())
                        .and_then(|client| {
                            let account = LocalAccount::open(&local_usid)
                                .map_err(|error| error.to_string())?;
                            let prekeys = account
                                .prepare_one_time_prekey_refill(100)
                                .map_err(|error| error.to_string())?;
                            if prekeys.is_empty() {
                                return Ok(0);
                            }
                            let published_ids =
                                prekeys.iter().map(|prekey| prekey.id).collect::<Vec<_>>();
                            client
                                .publish_one_time_prekeys(&session_for_refill, &prekeys)
                                .map_err(|error| error.to_string())?;
                            account
                                .mark_one_time_prekeys_published(&published_ids)
                                .map_err(|error| error.to_string())?;
                            Ok(prekeys.len())
                        });
                    let _ = sender.send(result);
                });
            }

            let inbox_pending = self.relay_inbox_task.is_some();
            if ui
                .add_enabled(
                    !inbox_pending,
                    egui::Button::new(if inbox_pending {
                        "Checking inbox…"
                    } else {
                        "Check relay inbox"
                    }),
                )
                .clicked()
            {
                let session_for_inbox = session.clone();
                let relay_url = self.relay_url.trim().to_owned();
                let local_usid = Zeroizing::new(account.usid().to_owned());
                let peer_usid = Zeroizing::new(contact.usid.clone());
                let peer_route = contact.hashed_usid.clone();
                let (sender, receiver) = mpsc::channel();
                self.relay_inbox_task = Some(receiver);
                self.relay_inbox_status = None;
                thread::spawn(move || {
                    let result = RelayClient::new(&relay_url)
                        .map_err(|error| error.to_string())
                        .and_then(|client| {
                            let account = LocalAccount::open(&local_usid)
                                .map_err(|error| error.to_string())?;
                            let mut contacts = account
                                .verified_contacts()
                                .map_err(|error| error.to_string())?;
                            let messages = client
                                .receive_messages(&session_for_inbox)
                                .map_err(|error| error.to_string())?;
                            let mut delivered = 0;
                            let mut pending = Vec::new();
                            for message in messages {
                                let Some(contact) = contacts.iter().find(|contact| {
                                    contact.hashed_usid == message.sender_route
                                        && contact.device_id == message.sender_device
                                        && !contact.usid.is_empty()
                                }) else {
                                    pending.push(PendingInboxMessage {
                                        delivery_id: message.delivery_id,
                                        sender_route: message.sender_route,
                                        sender_device: message.sender_device,
                                        reason: "Sender is not a verified contact",
                                    });
                                    continue;
                                };
                                let should_ack = match account
                                    .decrypt_from(&contact.usid, &message.envelope)
                                {
                                    Ok(_) => {
                                        delivered += 1;
                                        true
                                    }
                                    Err(pulse_core::account::AccountError::ReplayedMessage) => true,
                                    Err(_) => false,
                                };
                                if should_ack {
                                    if client
                                        .acknowledge_message(
                                            &session_for_inbox,
                                            message.delivery_id,
                                        )
                                        .is_err()
                                    {
                                        pending.push(PendingInboxMessage {
                                            delivery_id: message.delivery_id,
                                            sender_route: message.sender_route,
                                            sender_device: message.sender_device,
                                            reason: "Decrypted, but acknowledgement failed",
                                        });
                                    }
                                } else {
                                    pending.push(PendingInboxMessage {
                                        delivery_id: message.delivery_id,
                                        sender_route: message.sender_route,
                                        sender_device: message.sender_device,
                                        reason: "Message could not be decrypted",
                                    });
                                }
                            }
                            let history = account
                                .conversation(&peer_usid)
                                .map_err(|error| error.to_string())?;
                            for contact in &mut contacts {
                                use zeroize::Zeroize;
                                contact.usid.zeroize();
                            }
                            Ok(InboxOutcome {
                                peer_route,
                                history,
                                delivered,
                                pending,
                            })
                        });
                    let _ = sender.send(result);
                });
            }
        } else {
            ui.label(
                "Sign in to the relay from Settings to load this verified contact's pre-keys.",
            );
        }
        if let Some(status) = &self.session_status {
            ui.label(status);
        }
        if let Some(status) = &self.relay_inbox_status {
            ui.label(status);
        }
        if !self.inbox_pending_messages.is_empty() {
            ui.add_space(8.0);
            ui.heading("Messages needing review");
            ui.label("These messages were not added to conversation history. Discarding removes them from this relay inbox.");
            let relay_url = self.relay_url.trim().to_owned();
            let session_for_discard = relay_session.clone();
            let discard_in_progress = self.relay_discard_task.is_some();
            let mut discard_id = None;
            for message in &self.inbox_pending_messages {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} · device {} · {}",
                        short_route(&message.sender_route),
                        message.sender_device,
                        message.reason
                    ));
                    if ui
                        .add_enabled(!discard_in_progress, egui::Button::new("Discard"))
                        .clicked()
                    {
                        discard_id = Some(message.delivery_id);
                    }
                });
            }
            if let Some(delivery_id) = discard_id {
                if let Some(session) = session_for_discard {
                    let (sender, receiver) = mpsc::channel();
                    self.relay_discard_task = Some(receiver);
                    self.relay_discard_status = None;
                    thread::spawn(move || {
                        let result = RelayClient::new(&relay_url)
                            .map_err(|error| error.to_string())
                            .and_then(|client| {
                                client
                                    .acknowledge_message(&session, delivery_id)
                                    .map(|()| delivery_id)
                                    .map_err(|error| error.to_string())
                            });
                        let _ = sender.send(result);
                    });
                }
            }
            if let Some(status) = &self.relay_discard_status {
                ui.label(status);
            }
        }
        if self.chat_history_route.as_deref() != Some(selected.as_str()) {
            match account.conversation(&contact.usid) {
                Ok(history) => {
                    self.chat_history = history;
                    self.chat_history_route = Some(selected.clone());
                    self.chat_error = None;
                }
                Err(error) => self.chat_error = Some(error.to_string()),
            }
        }
        ui.label(format!(
            "Messages to {} are encrypted locally before you copy the envelope.",
            contact.alias
        ));

        ui.heading("Conversation history");
        if self.chat_history.is_empty() {
            ui.label("No local messages yet.");
        } else {
            let message_list = egui::ScrollArea::vertical()
                .id_salt("conversation-messages")
                .stick_to_bottom(true)
                .max_height(220.0)
                .show(ui, |ui| {
                    for message in &self.chat_history {
                        let direction = match message.direction {
                            MessageDirection::Outgoing => "You",
                            MessageDirection::Incoming => &contact.alias,
                        };
                        ui.group(|ui| {
                            ui.strong(direction);
                            ui.label(&message.text);
                        });
                    }
                });
            ui.ctx().accesskit_node_builder(message_list.id, |node| {
                node.set_label("Conversation messages");
                node.set_live(egui::accesskit::Live::Polite);
            });
            if ui
                .button("Clear this conversation's local history")
                .clicked()
            {
                match account.clear_conversation_history(&contact.usid) {
                    Ok(()) => {
                        self.chat_history.clear();
                        self.chat_incoming_plaintext = None;
                        self.chat_error = None;
                    }
                    Err(error) => self.chat_error = Some(error.to_string()),
                }
            }
        }

        ui.add_space(10.0);
        ui.heading("Compose");
        let draft_response = ui.add(
            egui::TextEdit::multiline(&mut self.chat_draft)
                .hint_text("Message text; kept in memory only")
                .desired_rows(5)
                .desired_width(f32::INFINITY),
        );
        if draft_response.changed() {
            self.chat_scan = None;
            self.chat_scan_draft = None;
            self.chat_scan_config = None;
            self.chat_warn_confirmed = false;
            self.chat_outgoing_json = None;
        }
        if ui.button("Scan draft").clicked() {
            match Engine::new(self.config.clone()) {
                Ok(engine) => {
                    let scan = engine.scan(&self.chat_draft);
                    self.chat_scan = Some(scan);
                    self.chat_scan_draft = Some(self.chat_draft.clone());
                    self.chat_scan_config = serde_json::to_string(&self.config).ok();
                    self.chat_warn_confirmed = false;
                    self.chat_error = None;
                }
                Err(error) => self.chat_error = Some(error.to_string()),
            }
        }
        if let Some(scan) = &self.chat_scan {
            if scan.has_violation {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    format!("{} DLP finding(s)", scan.violations.len()),
                );
                for finding in &scan.violations {
                    ui.label(format!(
                        "{} · {} · {}",
                        finding.rule_name, finding.category_label, finding.masked_snippet
                    ));
                }
                if self.config.mode == Mode::Redact {
                    ui.label("Redacted text will be encrypted and copied.");
                    let mut redacted_preview = scan.redacted_text.clone();
                    ui.add(
                        egui::TextEdit::multiline(&mut redacted_preview)
                            .interactive(false)
                            .desired_rows(3),
                    );
                }
            } else {
                ui.colored_label(egui::Color32::LIGHT_GREEN, "No enabled DLP rule matched.");
            }
            if scan.has_violation && self.config.mode == Mode::Warn {
                ui.checkbox(
                    &mut self.chat_warn_confirmed,
                    "Continue despite the DLP findings",
                );
            }
        }
        if let Some(error) = &self.chat_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
        let scan_is_current = self.chat_scan.is_some()
            && self.chat_scan_draft.as_deref() == Some(self.chat_draft.as_str())
            && self.chat_scan_config.as_deref()
                == serde_json::to_string(&self.config).ok().as_deref();
        let can_encrypt = scan_is_current
            && self.chat_scan.as_ref().is_some_and(|scan| {
                !(scan.has_violation && self.config.mode == Mode::Block)
                    && !(scan.has_violation
                        && self.config.mode == Mode::Warn
                        && !self.chat_warn_confirmed)
            });
        if ui
            .add_enabled(
                can_encrypt,
                egui::Button::new("Encrypt and prepare envelope"),
            )
            .clicked()
        {
            let payload = self.chat_scan.as_ref().map(|scan| {
                if self.config.mode == Mode::Redact {
                    scan.redacted_text.as_str()
                } else {
                    self.chat_draft.as_str()
                }
            });
            let result = payload
                .ok_or_else(|| "Scan this draft before encrypting.".to_owned())
                .and_then(|payload| {
                    account
                        .encrypt_for(&contact.usid, contact.device_id, payload.as_bytes())
                        .map_err(|error| error.to_string())
                })
                .and_then(|envelope| {
                    serde_json::to_string_pretty(&envelope)
                        .map_err(|error| format!("Could not serialize encrypted envelope: {error}"))
                });
            match result {
                Ok(json) => {
                    self.chat_outgoing_json = Some(json);
                    match account.conversation(&contact.usid) {
                        Ok(history) => self.chat_history = history,
                        Err(error) => self.chat_error = Some(error.to_string()),
                    }
                    if self.chat_history_route.as_deref() == Some(selected.as_str()) {
                        self.chat_error = None;
                    }
                }
                Err(error) => self.chat_error = Some(error),
            }
        }
        if let Some(envelope) = &self.chat_outgoing_json {
            ui.horizontal(|ui| {
                ui.strong("Encrypted envelope ready");
                if ui.button("Copy ciphertext JSON").clicked() {
                    ui.ctx().copy_text(envelope.clone());
                }
            });
            let mut preview = envelope.clone();
            ui.add(
                egui::TextEdit::multiline(&mut preview)
                    .interactive(false)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
            let relay_session = self
                .relay_session
                .as_ref()
                .filter(|session| session.route_id() == account.hashed_usid())
                .cloned();
            let can_send = relay_session.is_some();
            let send_pending = self.relay_send_task.is_some();
            if ui
                .add_enabled(
                    can_send && !send_pending,
                    egui::Button::new(if send_pending {
                        "Sending…"
                    } else {
                        "Send via relay"
                    }),
                )
                .clicked()
            {
                if let Some(relay_session) = relay_session.clone() {
                    let relay_url = self.relay_url.trim().to_owned();
                    let envelope_json = envelope.clone();
                    let (sender, receiver) = mpsc::channel();
                    self.relay_send_task = Some(receiver);
                    self.relay_send_status = None;
                    thread::spawn(move || {
                        let result = serde_json::from_str::<EncryptedEnvelope>(&envelope_json)
                            .map_err(|error| format!("Encrypted envelope is invalid: {error}"))
                            .and_then(|envelope| {
                                RelayClient::new(&relay_url)
                                    .map_err(|error| error.to_string())?
                                    .send_message(&relay_session, &envelope)
                                    .map_err(|error| error.to_string())
                            });
                        let _ = sender.send(result);
                    });
                }
            }
            if !can_send {
                ui.label("Sign in to the relay from Settings to send automatically.");
            }
            if let Some(status) = &self.relay_send_status {
                ui.label(status);
            }
        }

        ui.add_space(14.0);
        ui.heading("Receive an encrypted envelope");
        ui.add(
            egui::TextEdit::multiline(&mut self.chat_incoming_json)
                .hint_text("Paste envelope JSON from this verified contact")
                .desired_rows(4)
                .desired_width(f32::INFINITY),
        );
        if ui.button("Decrypt envelope").clicked() {
            let result = serde_json::from_str::<EncryptedEnvelope>(&self.chat_incoming_json)
                .map_err(|error| format!("Envelope JSON is invalid: {error}"))
                .and_then(|envelope| {
                    account
                        .decrypt_from(&contact.usid, &envelope)
                        .map_err(|error| error.to_string())
                })
                .and_then(|plaintext| {
                    String::from_utf8(plaintext)
                        .map_err(|_| "Decrypted message is not valid UTF-8.".to_owned())
                });
            match result {
                Ok(plaintext) => {
                    self.chat_incoming_plaintext = Some(plaintext);
                    match account.conversation(&contact.usid) {
                        Ok(history) => self.chat_history = history,
                        Err(error) => self.chat_error = Some(error.to_string()),
                    }
                    if self.chat_history_route.as_deref() == Some(selected.as_str()) {
                        self.chat_error = None;
                    }
                }
                Err(error) => self.chat_error = Some(error),
            }
        }
        if let Some(plaintext) = &self.chat_incoming_plaintext {
            ui.label("Decrypted plaintext (memory only):");
            let mut plaintext = plaintext.clone();
            ui.add(
                egui::TextEdit::multiline(&mut plaintext)
                    .interactive(false)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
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
        ui.label("Appearance");
        let mut theme_changed = false;
        ui.horizontal(|ui| {
            theme_changed |= ui
                .selectable_value(&mut self.dark_theme, true, "Dark")
                .changed();
            theme_changed |= ui
                .selectable_value(&mut self.dark_theme, false, "Light")
                .changed();
        });
        if theme_changed {
            pulse_theme::apply(ui.ctx(), self.dark_theme);
        }
        ui.add_space(pulse_theme::SPACE_4);
        ui.label("Interface size");
        ui.label("Scale text and controls to suit your display.");
        ui.horizontal_wrapped(|ui| {
            for (scale, label) in INTERFACE_SCALES
                .into_iter()
                .zip(["90%", "100%", "115%", "130%"])
            {
                if ui
                    .selectable_value(&mut self.interface_scale, scale, label)
                    .changed()
                {
                    pulse_theme::apply_interface_scale(ui.ctx(), self.interface_scale);
                }
            }
        });
        ui.add_space(8.0);
        ui.label("DLP preferences and custom rules are stored in the desktop app settings. Draft text is not saved.");
        ui.label("The local account vault uses OS credential storage. Relay access signs a challenge with the local identity key; the bearer token stays in memory and is not saved in app settings.");
        ui.add_space(10.0);
        ui.heading("Relay account");
        ui.horizontal(|ui| {
            ui.label("Relay URL");
            ui.text_edit_singleline(&mut self.relay_url);
        });
        ui.label(
            "Use HTTPS for remote relays. Plain HTTP is accepted only for localhost development.",
        );

        let mut login_action = None;
        let pending = self.relay_task.is_some();
        let local_route = self.account.as_ref().map(LocalAccount::hashed_usid);
        let has_matching_session = self
            .relay_session
            .as_ref()
            .is_some_and(|session| Some(session.route_id()) == local_route);
        if self.account.is_none() {
            ui.colored_label(
                egui::Color32::YELLOW,
                "Create or open a local account before connecting to the relay.",
            );
        } else {
            if has_matching_session {
                ui.colored_label(
                    egui::Color32::LIGHT_GREEN,
                    "Signed in to the relay for this local account.",
                );
            } else {
                ui.label("This account is not signed in to the relay.");
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !pending,
                        egui::Button::new(if pending {
                            "Connecting…"
                        } else {
                            "Register and sign in"
                        }),
                    )
                    .clicked()
                {
                    login_action = Some(true);
                }
                if ui
                    .add_enabled(!pending, egui::Button::new("Sign in"))
                    .clicked()
                {
                    login_action = Some(false);
                }
                if has_matching_session
                    && ui
                        .add_enabled(!pending, egui::Button::new("Sign out"))
                        .clicked()
                {
                    if let Some(session) = self.relay_session.take() {
                        self.relay_renew_at = None;
                        let relay_url = self.relay_url.trim().to_owned();
                        let (sender, receiver) = mpsc::channel();
                        self.relay_task = Some(receiver);
                        self.relay_error = None;
                        thread::spawn(move || {
                            let result = match RelayClient::new(&relay_url) {
                                Ok(client) => match client.logout(&session) {
                                    Ok(()) => Ok(()),
                                    Err(error) => Err((session, error.to_string())),
                                },
                                Err(error) => Err((session, error.to_string())),
                            };
                            let _ = sender.send(RelayTaskOutput::Logout(result));
                        });
                    }
                }
            });
        }
        if let Some(register) = login_action {
            if let Some(account) = self.account.as_ref() {
                let usid = account.usid().to_owned();
                let relay_url = self.relay_url.trim().to_owned();
                let (sender, receiver) = mpsc::channel();
                self.relay_task = Some(receiver);
                self.relay_error = None;
                thread::spawn(move || {
                    let result = RelayClient::new(&relay_url)
                        .map_err(|error| error.to_string())
                        .and_then(|client| {
                            let mut account =
                                LocalAccount::open(&usid).map_err(|error| error.to_string())?;
                            let session = if register {
                                client.register_and_login(&account)
                            } else {
                                client.login(&account)
                            }
                            .map_err(|error| error.to_string())?;

                            let key_status = maintain_account_keys(&client, &session, &mut account);
                            Ok((session, account, key_status))
                        });
                    let _ = sender.send(RelayTaskOutput::Login(result));
                });
            }
        }
        if let Some(error) = &self.relay_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }

        if self.account.is_some() {
            ui.add_space(16.0);
            ui.separator();
            ui.heading("Signed pre-keys");
            ui.label("Signed EC and Kyber keys refresh after seven days, with maintenance every ten minutes while signed in. You can also rotate now. Older private keys remain encrypted so clients with cached bundles can still start sessions.");
            if has_matching_session {
                let rotating = self.relay_rotation_task.is_some();
                if ui
                    .add_enabled(
                        !rotating,
                        egui::Button::new(if rotating {
                            "Rotating and publishing…"
                        } else {
                            "Rotate and publish signed pre-keys"
                        }),
                    )
                    .clicked()
                {
                    let account_usid = self
                        .account
                        .as_ref()
                        .map(|account| account.usid().to_owned())
                        .expect("account was checked above");
                    let relay_url = self.relay_url.trim().to_owned();
                    let session = self.relay_session.as_ref().cloned();
                    if let Some(session) = session {
                        let (sender, receiver) = mpsc::channel();
                        self.relay_rotation_task = Some(receiver);
                        self.session_status = None;
                        thread::spawn(move || {
                            let result =
                                rotate_and_publish_prekeys(&relay_url, &account_usid, &session);
                            let _ = sender.send(result);
                        });
                    }
                }
            } else {
                ui.weak("Sign in to this account's relay above to publish a rotation.");
            }
            if let Some(status) = &self.session_status {
                ui.label(status);
            }
        }
    }
}

fn maintain_account_keys(
    client: &RelayClient,
    session: &RelaySession,
    account: &mut LocalAccount,
) -> Option<String> {
    let mut status = Vec::new();
    match account
        .signed_prekeys_pending_publication()
        .and_then(|pending| {
            account
                .signed_prekeys_rotation_due()
                .map(|due| (pending, due))
        }) {
        Ok((pending, due)) if pending || due => {
            let rotation = if due && !pending {
                account.rotate_signed_prekeys().map(|_| ())
            } else {
                Ok(())
            };
            if let Some(error) = rotation
                .map_err(|error| error.to_string())
                .and_then(|()| {
                    client
                        .publish_bundle(session, account.public_bundle())
                        .map_err(|error| error.to_string())
                })
                .and_then(|()| {
                    account
                        .mark_signed_prekeys_published()
                        .map_err(|error| error.to_string())
                })
                .err()
            {
                status.push(format!("Signed pre-key refresh will retry: {error}"));
            }
        }
        Ok(_) => {}
        Err(error) => status.push(format!("Could not check signed pre-key refresh: {error}")),
    }

    match account.prepare_one_time_prekey_refill(100) {
        Ok(prekeys) if !prekeys.is_empty() => {
            let published_ids = prekeys.iter().map(|key| key.id).collect::<Vec<_>>();
            let result = client
                .publish_one_time_prekeys(session, &prekeys)
                .map_err(|error| error.to_string())
                .and_then(|()| {
                    account
                        .mark_one_time_prekeys_published(&published_ids)
                        .map_err(|error| error.to_string())
                });
            if let Err(error) = result {
                status.push(format!("One-time pre-key refill will retry: {error}"));
            }
        }
        Ok(_) => {}
        Err(error) => status.push(format!("Could not check one-time pre-keys: {error}")),
    }

    (!status.is_empty()).then(|| status.join("\n"))
}

fn rotate_and_publish_prekeys(
    relay_url: &str,
    account_usid: &str,
    session: &RelaySession,
) -> Result<(LocalAccount, Result<(), String>), String> {
    let mut account = LocalAccount::open(account_usid).map_err(|error| error.to_string())?;
    if !account
        .signed_prekeys_pending_publication()
        .map_err(|error| error.to_string())?
    {
        account
            .rotate_signed_prekeys()
            .map_err(|error| error.to_string())?;
    }
    let publish_result = RelayClient::new(relay_url)
        .map_err(|error| error.to_string())
        .and_then(|client| {
            client
                .publish_bundle(session, account.public_bundle())
                .map_err(|error| error.to_string())
        });
    let publish_result = if publish_result.is_ok() {
        account
            .mark_signed_prekeys_published()
            .map_err(|error| error.to_string())
    } else {
        publish_result
    };
    Ok((account, publish_result))
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Block => "Block",
        Mode::Warn => "Warn",
        Mode::Redact => "Redact",
    }
}

fn centered_empty_state(
    ui: &mut egui::Ui,
    title: &str,
    description: &str,
    content: impl FnOnce(&mut egui::Ui),
) {
    let available = ui.available_size();
    let height_id = ui.make_persistent_id(("centered-empty-state-height", title));
    let previous_height = ui
        .ctx()
        .data(|data| data.get_temp::<f32>(height_id))
        .unwrap_or(320.0);
    let vertical_offset = ((available.y - previous_height) * 0.5).max(0.0);
    ui.allocate_ui_with_layout(
        available,
        egui::Layout::top_down(egui::Align::Center),
        |ui| {
            ui.add_space(vertical_offset);
            let card_width = pulse_theme::CARD_WIDTH.min(available.x);
            let mut content_height = 0.0;
            ui.allocate_ui_with_layout(
                egui::vec2(card_width, 0.0),
                egui::Layout::top_down(egui::Align::Center),
                |ui| {
                    let frame = egui::Frame::new()
                        .fill(if ui.visuals().dark_mode {
                            pulse_theme::INK_HOVER
                        } else {
                            pulse_theme::PAPER
                        })
                        .stroke(egui::Stroke::new(1.0, pulse_theme::SOFT_INK))
                        .corner_radius(egui::CornerRadius::same(16))
                        .inner_margin(egui::Margin::same(pulse_theme::SPACE_10 as i8))
                        .show(ui, |ui| {
                            let inner_width = (card_width - pulse_theme::SPACE_10 * 2.0).max(0.0);
                            ui.set_width(inner_width);
                            ui.vertical_centered(|ui| {
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::Vec2::splat(pulse_theme::ICON_LARGE),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(
                                    rect.center(),
                                    rect.width() * 0.5,
                                    if ui.visuals().dark_mode {
                                        pulse_theme::INK_RAISED
                                    } else {
                                        pulse_theme::WHITE
                                    },
                                );
                                visuals::draw_icon(
                                    ui.painter(),
                                    egui::Rect::from_center_size(
                                        rect.center(),
                                        egui::Vec2::splat(pulse_theme::SPACE_8 * 1.5),
                                    ),
                                    visuals::Icon::Shield,
                                    if ui.visuals().dark_mode {
                                        pulse_theme::LIME
                                    } else {
                                        pulse_theme::INK
                                    },
                                );
                                ui.add_space(pulse_theme::SPACE_4);
                                visuals::text(
                                    ui,
                                    title,
                                    pulse_theme::semibold(pulse_theme::EMPTY_TITLE),
                                    visuals::text_color(ui, false),
                                    pulse_theme::EMPTY_TITLE * 1.2,
                                    true,
                                );
                                ui.add_space(pulse_theme::SPACE_3);
                                let body_width = ui
                                    .ctx()
                                    .fonts_mut(|fonts| {
                                        fonts
                                            .layout_no_wrap(
                                                "0".repeat(52),
                                                egui::FontId::proportional(pulse_theme::EMPTY_BODY),
                                                egui::Color32::WHITE,
                                            )
                                            .size()
                                            .x
                                    })
                                    .min(inner_width);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(body_width, 0.0),
                                    egui::Layout::top_down(egui::Align::Center),
                                    |ui| {
                                        ui.set_width(body_width);
                                        visuals::text(
                                            ui,
                                            description,
                                            egui::FontId::proportional(pulse_theme::EMPTY_BODY),
                                            visuals::text_color(ui, true),
                                            pulse_theme::EMPTY_LINE,
                                            true,
                                        );
                                    },
                                );
                                ui.add_space(pulse_theme::SPACE_6 + pulse_theme::SPACE_1);
                                content(ui);
                            });
                        });
                    content_height = frame.response.rect.height();
                },
            );
            ui.ctx().data_mut(|data| {
                data.insert_temp(height_id, content_height);
            });
            if (content_height - previous_height).abs() > 1.0 {
                ui.ctx().request_repaint();
            }
        },
    );
}

fn severity_name(severity: Severity) -> &'static str {
    severity.as_str()
}

fn short_route(route: &str) -> String {
    if route.len() <= 16 {
        route.to_owned()
    } else {
        format!("{}…{}", &route[..8], &route[route.len() - 8..])
    }
}

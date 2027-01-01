//! Desktop control panel built with egui.

use anyhow::{Context, Result};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// Commands produced by the tray icon and its menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrayCommand {
    Show,
    Toggle,
    Quit,
}

/// Minimal Win32 helpers for the tray: a hidden window receives no WM_PAINT
/// messages, so the egui loop sleeps until the window is shown again. The
/// tray listener thread shows the main window with `ShowWindow` and then
/// asks egui for a repaint.
#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(class: *const u16, title: *const u16) -> *mut c_void;
        fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    }

    /// Make the main window visible (called from the tray listener thread).
    pub fn show_main_window() {
        let class: Vec<u16> = "Window Class\0".encode_utf16().collect();
        let title: Vec<u16> = "Obscura Local\0".encode_utf16().collect();
        unsafe {
            let hwnd = FindWindowW(class.as_ptr(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, 5); // SW_SHOW
                SetForegroundWindow(hwnd);
            }
        }
    }
}

#[cfg(not(windows))]
mod win {
    pub fn show_main_window() {}
}

use crate::config::Config;
use crate::diagnostics::{ConnectivityReport, Diagnostics, DomainReport, ProbeState};
use crate::dns;
use crate::dpi::engine::{backend_available, DpiController};
use crate::logging::{Event, Level, Logger};
use crate::resolver::{EndpointHealth, ResolverPool};
use crate::server::Running;
use crate::sysdns::{ApplyResult, LeakReport, SystemDns, Watchdog};
use crate::validation::{self, DnssecMode, ValidationStatus, Validator};

/// Page titles: 0 is the home page with the round bypass button, the rest are
/// sub-pages opened from the tiles under it.
const PAGES: [&str; 5] = ["", "Настройки", "Диагностика", "DNS", "Журнал"];

/// Navigation tiles shown under the round button on the home page.
const NAV: [(&str, usize, &str); 4] = [
    ("Настройки", 1, "DNS и обход DPI"),
    ("DNS", 3, "Служба и системный DNS"),
    ("Диагностика", 2, "Домен, резолверы, DNSSEC"),
    ("Журнал", 4, "События приложения"),
];

// Palette: near-black background with a violet accent.
const BG: egui::Color32 = egui::Color32::from_rgb(0x0b, 0x0b, 0x0f);
const SURFACE: egui::Color32 = egui::Color32::from_rgb(0x15, 0x15, 0x1c);
const SURFACE_HOVER: egui::Color32 = egui::Color32::from_rgb(0x22, 0x22, 0x2d);
const FIELD: egui::Color32 = egui::Color32::from_rgb(0x1c, 0x1c, 0x25);
const BORDER: egui::Color32 = egui::Color32::from_rgb(0x2c, 0x2c, 0x3a);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0xe9, 0xe9, 0xf2);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x8b, 0x8b, 0x9e);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x7c, 0x6c, 0xff);
const ACCENT_HOVER: egui::Color32 = egui::Color32::from_rgb(0x92, 0x85, 0xff);
const SUCCESS: egui::Color32 = egui::Color32::from_rgb(0x3d, 0xd6, 0x8c);
const DANGER: egui::Color32 = egui::Color32::from_rgb(0xff, 0x5c, 0x6e);

/// Apply the dark theme: black background, violet accent, rounded controls.
fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = FIELD;
    visuals.faint_bg_color = egui::Color32::from_rgb(0x12, 0x12, 0x18);
    visuals.code_bg_color = FIELD;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.hyperlink_color = ACCENT_HOVER;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, BORDER);

    let rounding = egui::Rounding::same(9.0_f32);
    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.rounding = rounding;

    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.rounding = rounding;

    visuals.widgets.hovered.bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.rounding = rounding;

    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT_HOVER);
    visuals.widgets.active.rounding = rounding;

    visuals.widgets.open.bg_fill = FIELD;
    visuals.widgets.open.weak_bg_fill = FIELD;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.open.rounding = rounding;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = egui::Vec2::new(16.0, 8.0);
    style.spacing.item_spacing = egui::Vec2::new(10.0, 8.0);
    style.spacing.interact_size = egui::Vec2::new(44.0, 30.0);
    style.spacing.combo_width = 160.0;
    ctx.set_style(style);
}

/// Create the notification-area icon with its menu. Returns `None` when the
/// icon cannot be created (the app then keeps the normal close behaviour).
fn build_tray() -> Option<TrayIcon> {
    let bytes = include_bytes!("../assets/icons/obscura-local.ico");
    let directory = ico::IconDir::read(std::io::Cursor::new(&bytes[..])).ok()?;
    let entry = directory
        .entries()
        .iter()
        .max_by_key(|entry| entry.width())?;
    let image = entry.decode().ok()?;
    let icon =
        tray_icon::Icon::from_rgba(image.rgba_data().to_vec(), image.width(), image.height())
            .ok()?;
    let menu = Menu::new();
    let show = MenuItem::with_id("show", "Показать окно", true, None);
    let toggle = MenuItem::with_id("toggle", "Включить / выключить обход DPI", true, None);
    let quit = MenuItem::with_id("quit", "Выход", true, None);
    menu.append(&show).ok()?;
    menu.append(&toggle).ok()?;
    menu.append(&PredefinedMenuItem::separator()).ok()?;
    menu.append(&quit).ok()?;
    TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Obscura Local — обход DPI")
        .with_icon(icon)
        .build()
        .ok()
}

/// Forward tray icon clicks and menu selections to the application and wake
/// the egui loop, so tray actions work even while the window is hidden.
fn spawn_tray_listener(tx: mpsc::Sender<TrayCommand>, ctx: egui::Context, logger: Logger) {
    let menu_tx = tx.clone();
    let menu_ctx = ctx.clone();
    let menu_log = logger.clone();
    std::thread::Builder::new()
        .name("tray-menu".to_string())
        .spawn(move || loop {
            let Ok(event) = MenuEvent::receiver().recv() else {
                return;
            };
            let command = match event.id().as_ref() {
                "show" => TrayCommand::Show,
                "toggle" => TrayCommand::Toggle,
                "quit" => TrayCommand::Quit,
                _ => continue,
            };
            menu_log.info(format!("Трей: пункт меню {command:?}"));
            if menu_tx.send(command).is_err() {
                return;
            }
            // A hidden window gets no paint events, so wake the egui loop by
            // showing the window first; `poll_tray` then does the real work.
            win::show_main_window();
            menu_ctx.request_repaint();
        })
        .ok();
    std::thread::Builder::new()
        .name("tray-click".to_string())
        .spawn(move || loop {
            let Ok(event) = TrayIconEvent::receiver().recv() else {
                return;
            };
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                logger.info("Трей: клик по иконке");
                if tx.send(TrayCommand::Show).is_err() {
                    return;
                }
                win::show_main_window();
                ctx.request_repaint();
            }
        })
        .ok();
}

pub fn run(config_path: Option<PathBuf>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 680.0])
            .with_min_inner_size([760.0, 560.0])
            .with_title("Obscura Local"),
        ..Default::default()
    };
    eframe::run_native(
        "Obscura Local",
        options,
        Box::new(move |cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(ObscuraApp::new(
                config_path.clone(),
                cc.egui_ctx.clone(),
            )))
        }),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e:?}"))
}

enum Pending {
    Domain(DomainReport),
    Resolvers(Vec<EndpointHealth>),
    Connectivity(ConnectivityReport),
    Dnssec {
        domain: String,
        status: ValidationStatus,
        reason: String,
    },
    SystemDns(std::result::Result<ApplyResult, String>),
    Dpi(std::result::Result<DpiController, String>),
    Message(String),
}

struct ObscuraApp {
    config: Config,
    config_path: PathBuf,
    logger: Logger,
    runtime: Option<tokio::runtime::Runtime>,
    running: Option<Running>,
    watchdog: Option<Watchdog>,
    system_dns: Option<Arc<SystemDns>>,
    status: String,
    tab: usize,
    domain: String,
    pending_rx: mpsc::Receiver<Pending>,
    pending_tx: mpsc::Sender<Pending>,
    domain_report: Option<DomainReport>,
    dnssec_report: Option<(String, ValidationStatus, String)>,
    resolvers: Vec<EndpointHealth>,
    connectivity: Option<ConnectivityReport>,
    busy: bool,
    endpoints_text: String,
    sysdns_message: String,
    leak_report: Option<LeakReport>,
    dpi: Option<DpiController>,
    dpi_busy: bool,
    /// Set when the user stops the bypass while the engine is still starting:
    /// the freshly created controller is stopped instead of being stored.
    dpi_cancel_start: bool,
    dpi_auto_started: bool,
    dpi_ports_text: String,
    dpi_hosts_text: String,
    dpi_message: String,
    tray: Option<TrayIcon>,
    tray_tooltip: String,
    tray_rx: mpsc::Receiver<TrayCommand>,
    quitting: bool,
}

impl ObscuraApp {
    fn new(config_path: Option<PathBuf>, egui_ctx: egui::Context) -> Self {
        let path = Config::resolve_path(config_path.as_deref());
        let config = Config::load(&path).unwrap_or_default();
        let logger = Logger::new(512);
        // Mirror the event log to a file next to the configuration, so DPI
        // decisions can be inspected after the fact.
        if let Some(parent) = path.parent() {
            logger.attach_file(parent.join("obscura.log"));
        }
        let (pending_tx, pending_rx) = mpsc::channel();
        let dpi_ports_text = config
            .dpi
            .ports
            .iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let dpi_hosts_text = config.dpi.hosts.join("\n");
        let tray = build_tray();
        let (tray_tx, tray_rx) = mpsc::channel();
        if tray.is_some() {
            spawn_tray_listener(tray_tx, egui_ctx, logger.clone());
        } else {
            logger.warn("Трей недоступен: не удалось создать иконку в области уведомлений");
        }
        Self {
            config,
            config_path: path,
            logger,
            runtime: None,
            running: None,
            watchdog: None,
            system_dns: None,
            status: "Служба остановлена".to_string(),
            tab: 0,
            domain: "example.com".to_string(),
            pending_rx,
            pending_tx,
            domain_report: None,
            dnssec_report: None,
            resolvers: Vec::new(),
            connectivity: None,
            busy: false,
            endpoints_text: String::new(),
            sysdns_message: String::new(),
            leak_report: None,
            dpi: None,
            dpi_busy: false,
            dpi_cancel_start: false,
            dpi_auto_started: false,
            dpi_ports_text,
            dpi_hosts_text,
            dpi_message: String::new(),
            tray,
            tray_tooltip: "Obscura Local — обход DPI".to_string(),
            tray_rx,
            quitting: false,
        }
    }

    fn ensure_runtime(&mut self) -> Result<()> {
        if self.runtime.is_none() {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("cannot build the tokio runtime")?;
            self.runtime = Some(runtime);
        }
        Ok(())
    }

    fn start_service(&mut self) {
        if self.running.is_some() {
            return;
        }
        if let Err(error) = self.config.validate() {
            self.status = format!("Ошибка конфигурации: {error}");
            self.logger.error(self.status.clone());
            return;
        }
        let runtime = match self.ensure_runtime() {
            Ok(()) => self.runtime.as_ref().expect("runtime initialised"),
            Err(error) => {
                self.status = format!("{error}");
                return;
            }
        };
        match Running::spawn(runtime, &self.config, self.logger.clone()) {
            Ok(handle) => {
                self.running = Some(handle);
                self.status = format!("Запуск на {}", self.config.server.bind);
                self.logger.info(format!("service start requested on {}", self.config.server.bind));
            }
            Err(error) => {
                self.status = format!("Не удалось запустить службу: {error}");
                self.logger.error(self.status.clone());
            }
        }
    }

    fn stop_service(&mut self) {
        if let Some(handle) = self.running.take() {
            let stopped = handle.stop_and_wait(Duration::from_secs(2));
            if stopped {
                self.status = "Служба остановлена".to_string();
                self.logger.info("DNS service stopped");
            } else {
                self.status = "Остановка…".to_string();
                self.logger
                    .warn("DNS service did not confirm stop within 2 s");
            }
        }
        if let Some(mut watchdog) = self.watchdog.take() {
            watchdog.stop();
            self.logger.info("watchdog stopped");
        }
    }

    fn save_config(&mut self) {
        self.config.resolver.endpoints = self
            .endpoints_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        match self.config.save(&self.config_path) {
            Ok(()) => {
                self.status = format!("Настройки сохранены в {}", self.config_path.display());
                self.logger.info(self.status.clone());
            }
            Err(error) => {
                self.status = format!("Ошибка сохранения: {error}");
                self.logger.error(self.status.clone());
            }
        }
    }

    fn check_domain(&mut self) {
        if self.busy {
            return;
        }
        let name = self.domain.trim().to_string();
        if name.is_empty() {
            self.status = "Укажите домен для проверки".to_string();
            return;
        }
        let config = self.config.clone();
        let tx = self.pending_tx.clone();
        let runtime = match self.ensure_runtime() {
            Ok(()) => self.runtime.as_ref().expect("runtime initialised"),
            Err(error) => {
                self.status = format!("{error}");
                return;
            }
        };
        self.busy = true;
        self.status = format!("Проверка {name}…");
        runtime.spawn(async move {
            let result = async {
                let pool = ResolverPool::new(
                    config.resolver.endpoints.clone(),
                    config.request_timeout(),
                    config.max_backoff(),
                    !config.policy.strict,
                )?;
                let diagnostics = Diagnostics::new(pool, Duration::from_secs(4));
                let report = diagnostics.check_domain(&name, dns::TYPE_A).await;
                Ok::<DomainReport, anyhow::Error>(report)
            }
            .await;
            match result {
                Ok(report) => {
                    let _ = tx.send(Pending::Domain(report));
                }
                Err(error) => {
                    let _ = tx.send(Pending::Message(format!("Диагностика не выполнена: {error}")));
                }
            }
        });
    }

    fn refresh_resolvers(&mut self) {
        if self.busy {
            return;
        }
        let config = self.config.clone();
        let tx = self.pending_tx.clone();
        let runtime = match self.ensure_runtime() {
            Ok(()) => self.runtime.as_ref().expect("runtime initialised"),
            Err(error) => {
                self.status = format!("{error}");
                return;
            }
        };
        self.busy = true;
        self.status = "Опрос резолверов…".to_string();
        runtime.spawn(async move {
            let result = async {
                let pool = ResolverPool::new(
                    config.resolver.endpoints.clone(),
                    config.request_timeout(),
                    config.max_backoff(),
                    !config.policy.strict,
                )?;
                Ok::<Vec<EndpointHealth>, anyhow::Error>(pool.health().await)
            }
            .await;
            match result {
                Ok(health) => {
                    let _ = tx.send(Pending::Resolvers(health));
                }
                Err(error) => {
                    let _ = tx.send(Pending::Message(format!("Резолверы недоступны: {error}")));
                }
            }
        });
    }

    fn check_connectivity(&mut self) {
        if self.busy {
            return;
        }
        let config = self.config.clone();
        let tx = self.pending_tx.clone();
        let runtime = match self.ensure_runtime() {
            Ok(()) => self.runtime.as_ref().expect("runtime initialised"),
            Err(error) => {
                self.status = format!("{error}");
                return;
            }
        };
        self.busy = true;
        self.status = "Проверка связности…".to_string();
        runtime.spawn(async move {
            let result = async {
                let pool = ResolverPool::new(
                    config.resolver.endpoints.clone(),
                    config.request_timeout(),
                    config.max_backoff(),
                    !config.policy.strict,
                )?;
                let diagnostics = Diagnostics::new(pool, Duration::from_secs(4));
                Ok::<ConnectivityReport, anyhow::Error>(diagnostics.connectivity().await)
            }
            .await;
            match result {
                Ok(report) => {
                    let _ = tx.send(Pending::Connectivity(report));
                }
                Err(error) => {
                    let _ = tx.send(Pending::Message(format!("Проверка не выполнена: {error}")));
                }
            }
        });
    }

    fn check_dnssec(&mut self) {
        if self.busy {
            return;
        }
        let name = self.domain.trim().to_string();
        if name.is_empty() {
            self.status = "Укажите домен для проверки DNSSEC".to_string();
            return;
        }
        let config = self.config.clone();
        let tx = self.pending_tx.clone();
        let runtime = match self.ensure_runtime() {
            Ok(()) => self.runtime.as_ref().expect("runtime initialised"),
            Err(error) => {
                self.status = format!("{error}");
                return;
            }
        };
        self.busy = true;
        self.status = format!("Проверка DNSSEC для {name}…");
        runtime.spawn(async move {
            let result = async {
                let pool = Arc::new(ResolverPool::new(
                    config.resolver.endpoints.clone(),
                    config.request_timeout(),
                    config.max_backoff(),
                    !config.policy.strict,
                )?);
                let query = dns::build_query_do(0x3c1d, &name, dns::TYPE_A);
                let answer = pool.resolve(&query).await?;
                let validator = Validator::new(pool, DnssecMode::Validate, validation::root_anchors());
                Ok::<(ValidationStatus, String), anyhow::Error>(
                    validator.validate(&query, &answer).await?,
                )
            }
            .await;
            match result {
                Ok((status, reason)) => {
                    let _ = tx.send(Pending::Dnssec {
                        domain: name,
                        status,
                        reason,
                    });
                }
                Err(error) => {
                    let _ = tx.send(Pending::Message(format!("Проверка DNSSEC не выполнена: {error}")));
                }
            }
        });
    }

    fn system_dns_manager(&mut self) -> Arc<SystemDns> {
        if self.system_dns.is_none() {
            let path = self
                .config_path
                .parent()
                .map(|parent| parent.join("system-dns.toml"))
                .unwrap_or_else(|| PathBuf::from("system-dns.toml"));
            self.system_dns = Some(Arc::new(SystemDns::new(path, self.logger.clone())));
        }
        self.system_dns.as_ref().unwrap().clone()
    }

    fn apply_system_dns(&mut self) {
        let manager = self.system_dns_manager();
        let bind = match self.config.socket_addr() {
            Ok(addr) => addr,
            Err(error) => {
                self.sysdns_message = format!("{error}");
                return;
            }
        };
        let tx = self.pending_tx.clone();
        std::thread::spawn(move || {
            let result = manager.apply(bind);
            let _ = tx.send(Pending::SystemDns(result.map_err(|e| e.to_string())));
        });
        self.sysdns_message = "Применение системных настроек…".to_string();
    }

    fn restore_system_dns(&mut self) {
        let manager = self.system_dns_manager();
        let tx = self.pending_tx.clone();
        std::thread::spawn(move || {
            let result = manager.restore();
            let _ = tx.send(Pending::SystemDns(result.map_err(|e| e.to_string())));
        });
        self.sysdns_message = "Восстановление системных настроек…".to_string();
    }

    /// Drop a service handle whose startup failed (for example a port bind
    /// error) so the start button becomes available again and the overview
    /// stops showing stale metrics. When the service started on a fallback
    /// port (the configured DNS port was taken), the status shows the actual
    /// address so the user can point the system resolver at it.
    fn refresh_service_state(&mut self) {
        let failed = match &self.running {
            Some(handle) => match handle.status() {
                Ok(_) => false,
                Err(message) => message != "starting",
            },
            None => false,
        };
        if failed {
            let message = self
                .running
                .as_ref()
                .and_then(|handle| handle.status().err())
                .unwrap_or_default();
            self.running = None;
            self.status = format!("Ошибка запуска службы: {message}");
            self.logger.error(format!("DNS service failed to start: {message}"));
            return;
        }
        if let Some(handle) = &self.running {
            if let Ok(addr) = handle.status() {
                if addr.port() != self.config.socket_addr().map(|a| a.port()).unwrap_or(0) {
                    self.status = format!(
                        "Служба слушает {addr} — DNS порт {} занят, укажите его в настройках системного DNS",
                        self.config.socket_addr().map(|a| a.port()).unwrap_or(0)
                    );
                }
            }
        }
    }

    fn poll_pending(&mut self) {
        while let Ok(message) = self.pending_rx.try_recv() {
            self.busy = false;
            match message {
                Pending::Domain(report) => {
                    self.status = format!("Проверка завершена: {}", report.verdict.label());
                    self.domain_report = Some(report);
                }
                Pending::Resolvers(health) => {
                    let failing = health.iter().filter(|h| !h.healthy).count();
                    self.status = format!("Резолверов: {}, проблемных: {failing}", health.len());
                    self.resolvers = health;
                }
                Pending::Connectivity(report) => {
                    self.status = "Проверка связности завершена".to_string();
                    self.connectivity = Some(report);
                }
                Pending::Dnssec {
                    domain,
                    status,
                    reason,
                } => {
                    self.status = format!("DNSSEC {domain}: {}", status.label());
                    self.dnssec_report = Some((domain, status, reason));
                }
                Pending::SystemDns(result) => match result {
                    Ok(applied) => {
                        self.sysdns_message = format!(
                            "Изменено: {}{}",
                            applied.changed.join(", "),
                            if applied.skipped.is_empty() {
                                String::new()
                            } else {
                                format!("; пропущено: {}", applied.skipped.join(", "))
                            }
                        );
                        self.status = self.sysdns_message.clone();
                    }
                    Err(error) => {
                        self.sysdns_message = format!("Ошибка: {error}");
                        self.status = self.sysdns_message.clone();
                        self.logger.error(self.sysdns_message.clone());
                    }
                },
                Pending::Dpi(result) => {
                    self.dpi_busy = false;
                    match result {
                        Ok(mut controller) if self.dpi_cancel_start || self.quitting => {
                            // The user stopped the bypass (or quit) while the
                            // engine was still starting: do not keep it alive.
                            controller.stop();
                            self.dpi_cancel_start = false;
                            self.dpi_message = "Движок остановлен".to_string();
                            self.status = "Обход DPI остановлен".to_string();
                            self.logger.info("DPI engine stopped (start cancelled)");
                        }
                        Ok(controller) => {
                            self.dpi_cancel_start = false;
                            let status = controller.status();
                            self.dpi_message = format!(
                                "{} — {}",
                                if status.active {
                                    "Обход включён"
                                } else {
                                    "Прямой доступ работает, обход не требуется"
                                },
                                controller.strategy().describe()
                            );
                            self.status = format!(
                                "Обход DPI: {}",
                                self.dpi_message
                            );
                            self.logger.info(self.status.clone());
                            self.logger.info(
                                "DPI: перезапустите браузер, чтобы он пересоздал соединения с новым обходом",
                            );
                            self.dpi = Some(controller);
                        }
                        Err(error) => {
                            self.dpi_message = format!("Не удалось запустить: {error}");
                            self.status = self.dpi_message.clone();
                            self.logger.error(format!("DPI engine failed: {error}"));
                        }
                    }
                }
                Pending::Message(message) => {
                    self.status = message;
                }
            }
        }
    }
}

impl ObscuraApp {
    fn start_dpi(&mut self) {
        if self.dpi.is_some() || self.dpi_busy {
            return;
        }
        if let Err(error) = self.config.validate() {
            self.dpi_message = format!("Ошибка конфигурации: {error}");
            return;
        }
        let config = self.config.clone();
        let logger = self.logger.clone();
        let tx = self.pending_tx.clone();
        let cache_path = self.config_path.with_file_name("dpi-cache.toml");
        self.dpi_cancel_start = false;
        self.dpi_busy = true;
        self.dpi_message = "Проверка доступа и запуск движка…".to_string();
        self.status = "Проверка доступа и подбор стратегии обхода DPI…".to_string();
        std::thread::spawn(move || {
            let result = DpiController::start_with_cache(&config, logger, Some(cache_path))
                .map_err(|e| e.to_string());
            let _ = tx.send(Pending::Dpi(result));
        });
    }

    fn stop_dpi(&mut self) {
        if self.dpi_busy {
            // Cancel a start that is still in progress: `poll_pending` will
            // stop the controller as soon as it arrives.
            self.dpi_cancel_start = true;
        }
        if let Some(mut controller) = self.dpi.take() {
            controller.stop();
            if controller.has_live_threads() {
                self.logger.warn(
                    "DPI: фоновый поток движка ещё завершается (проба в процессе), он остановится сам",
                );
            } else {
                self.logger.info("DPI engine stopped: все потоки движка завершены");
            }
            self.dpi_message = "Движок остановлен".to_string();
            self.status = "Обход DPI остановлен".to_string();
            self.logger.info(
                "DPI: перехват снят; уже открытые соединения браузера могут жить до перезапуска — закройте браузер или вкладки",
            );
        }
    }

    /// Read the DPI text fields back into the configuration and save it.
    fn save_dpi_config(&mut self) {
        let ports: Vec<u16> = self
            .dpi_ports_text
            .split(|c| c == ',' || c == ' ' || c == ';')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .filter_map(|value| value.parse::<u16>().ok())
            .collect();
        // An empty list means every TCP port.
        self.config.dpi.ports = ports;
        self.config.dpi.hosts = self
            .dpi_hosts_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        match self.config.save(&self.config_path) {
            Ok(()) => {
                self.dpi_message = format!("Настройки сохранены в {}", self.config_path.display());
                self.status = self.dpi_message.clone();
                self.logger.info(self.dpi_message.clone());
                // Apply the new parameters immediately: restart the engine if
                // it is running so the changes take effect without a manual
                // stop/start.
                if self.dpi.is_some() {
                    self.stop_dpi();
                    self.start_dpi();
                }
            }
            Err(error) => {
                self.dpi_message = format!("Ошибка сохранения: {error}");
                self.logger.error(self.dpi_message.clone());
            }
        }
    }

    /// Delete the learned strategy cache and restart the engine so it starts
    /// probing from scratch (useful after a network change).
    fn clear_strategy_cache(&mut self) {
        let path = self.config_path.with_file_name("dpi-cache.toml");
        self.dpi_message = match std::fs::remove_file(&path) {
            Ok(()) => format!("Кэш стратегий удалён: {}", path.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                "Кэш стратегий уже пуст".to_string()
            }
            Err(error) => format!("Не удалось удалить кэш стратегий: {error}"),
        };
        self.status = self.dpi_message.clone();
        self.logger.info(self.dpi_message.clone());
        if self.dpi.is_some() {
            self.stop_dpi();
            self.start_dpi();
        }
    }

    fn show_window(&self, ctx: &egui::Context) {
        self.logger.info("Трей: показываю окно");
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    /// Handle tray icon clicks and tray menu events.
    fn poll_tray(&mut self, ctx: &egui::Context) {
        while let Ok(command) = self.tray_rx.try_recv() {
            match command {
                TrayCommand::Show => self.show_window(ctx),
                TrayCommand::Toggle => {
                    if self.dpi.is_some() || self.dpi_busy {
                        self.stop_dpi();
                    } else {
                        self.start_dpi();
                    }
                }
                TrayCommand::Quit => self.quit(ctx),
            }
        }
    }

    /// Really exit the application (tray menu "Выход").
    fn quit(&mut self, _ctx: &egui::Context) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        self.logger.info("Выход из приложения по команде из трея");
        self.stop_dpi();
        self.stop_service();
        if self.config.system_dns.restore_on_exit {
            let manager = self.system_dns_manager();
            if manager.has_snapshot() {
                let _ = manager.restore();
            }
        }
        // Stop the tokio runtime (pending diagnostics/service tasks) and remove
        // the tray icon, then verify that nothing is left running in the
        // background before terminating the process.
        self.shutdown_background();
        self.verify_background_stopped();
        // All resources are released; exit the process directly, like eframe
        // itself does on a normal window close.
        std::process::exit(0);
    }

    /// Stop the tokio runtime and drop the tray icon, so no background task or
    /// notification-area icon survives the exit.
    fn shutdown_background(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_millis(500));
        }
        if self.tray.take().is_some() {
            self.logger.info("Трей: иконка удалена");
        }
    }

    /// Check that every background component is stopped and log the result.
    /// Returns `true` when nothing is left running.
    fn verify_background_stopped(&self) -> bool {
        let dpi_alive = self.dpi.is_some() || self.dpi_busy;
        let service_alive = self.running.is_some();
        let watchdog_alive = self.watchdog.is_some();
        let runtime_alive = self.runtime.is_some();
        let clean = !dpi_alive && !service_alive && !watchdog_alive && !runtime_alive;
        if clean {
            self.logger
                .info("Проверка завершения: фоновые процессы остановлены, выход");
        } else {
            self.logger.warn(format!(
                "Проверка завершения: остались активными dpi={dpi_alive}, service={service_alive}, watchdog={watchdog_alive}, runtime={runtime_alive}; процесс завершается принудительно"
            ));
        }
        clean
    }
}

/// Draw a large round toggle button. Returns true when it was clicked.
fn round_toggle_button(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    fill: egui::Color32,
    hover: egui::Color32,
    enabled: bool,
) -> bool {
    let radius = 96.0_f32;
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(
        egui::Vec2::new(radius * 2.0, radius * 2.0),
        sense,
    );
    let hovered = enabled && response.hovered();
    let color = if hovered { hover } else { fill };
    let painter = ui.painter();
    // Soft outer ring and a subtle inner edge.
    painter.circle_stroke(
        rect.center(),
        radius + 6.0,
        egui::Stroke::new(2.0_f32, color.gamma_multiply(0.35)),
    );
    painter.circle_filled(rect.center(), radius, color);
    painter.circle_stroke(
        rect.center(),
        radius,
        egui::Stroke::new(1.5_f32, color.gamma_multiply(1.25)),
    );
    painter.text(
        rect.center() + egui::Vec2::new(0.0, -10.0),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::proportional(20.0),
        egui::Color32::WHITE,
    );
    painter.text(
        rect.center() + egui::Vec2::new(0.0, 16.0),
        egui::Align2::CENTER_CENTER,
        subtitle,
        egui::FontId::proportional(12.5),
        egui::Color32::from_rgba_unmultiplied(255, 255, 255, 200),
    );
    if enabled {
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
    } else {
        false
    }
}

impl eframe::App for ObscuraApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_pending();
        self.refresh_service_state();
        self.poll_tray(ctx);
        // Keep the tray tooltip in sync so the user can see at a glance
        // whether the bypass is still running while the window is hidden.
        if let Some(tray) = &self.tray {
            let tooltip = if self.dpi.is_some() {
                "Obscura Local — обход DPI включён"
            } else if self.dpi_busy {
                "Obscura Local — запуск обхода…"
            } else {
                "Obscura Local — обход DPI выключен"
            };
            if self.tray_tooltip != tooltip {
                self.tray_tooltip = tooltip.to_string();
                let _ = tray.set_tooltip(Some(tooltip));
            }
        }
        // The window close button hides the app to the tray while the bypass
        // keeps running. Use "Выход" in the tray menu to really quit.
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.status = "Свёрнуто в трей — обход продолжает работать".to_string();
        }
        // Auto-start the DPI bypass once, if enabled in the configuration.
        if !self.dpi_auto_started {
            self.dpi_auto_started = true;
            if self.config.dpi.enabled {
                self.start_dpi();
            }
        }

        if self.tab != 0 {
            let title = PAGES.get(self.tab).copied().unwrap_or("");
            egui::TopBottomPanel::top("nav").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("← На главную").clicked() {
                        self.tab = 0;
                    }
                    ui.separator();
                    ui.label(
                        egui::RichText::new(title)
                            .strong()
                            .size(16.0)
                            .color(TEXT),
                    );
                });
            });
        }
        egui::TopBottomPanel::bottom("status-bar").show(ctx, |ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(&self.status).color(MUTED))
                    .truncate(),
            );
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            0 => self.tab_home(ui),
            1 => self.tab_settings(ui),
            2 => self.tab_diagnostics(ui),
            3 => self.tab_dns(ui),
            _ => self.tab_log(ui),
        });

        ctx.request_repaint_after(Duration::from_millis(400));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop_dpi();
        self.stop_service();
        if self.config.system_dns.restore_on_exit {
            if let Some(manager) = &self.system_dns {
                if manager.has_snapshot() {
                    let _ = manager.restore();
                }
            }
        }
        self.shutdown_background();
        self.verify_background_stopped();
    }
}

impl ObscuraApp {
    /// Home page: one large round button controls the DPI bypass, and four
    /// tiles under it open settings, DNS, diagnostics and the log.
    fn tab_home(&mut self, ui: &mut egui::Ui) {
        let dpi_status = self.dpi.as_ref().map(|controller| controller.status());
        let running = dpi_status.as_ref().map(|s| s.running).unwrap_or(false);
        let active = dpi_status.as_ref().map(|s| s.active).unwrap_or(false);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("Obscura Local")
                            .size(28.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.label(
                        egui::RichText::new("Локальный DNS-прокси и обход DPI")
                            .color(MUTED),
                    );
                    ui.add_space(18.0);

                    let (title, subtitle, fill, hover) = if self.dpi_busy {
                        (
                            "ПРОВЕРКА…",
                            "подбор стратегии",
                            ACCENT.gamma_multiply(0.7),
                            ACCENT.gamma_multiply(0.7),
                        )
                    } else if running && active {
                        (
                            "ВЫКЛЮЧИТЬ",
                            "обход активен",
                            SUCCESS,
                            SUCCESS.gamma_multiply(1.15),
                        )
                    } else if running {
                        (
                            "ВЫКЛЮЧИТЬ",
                            "прямой доступ",
                            ACCENT,
                            ACCENT_HOVER,
                        )
                    } else {
                        ("ВКЛЮЧИТЬ", "обход DPI", ACCENT, ACCENT_HOVER)
                    };
                    if round_toggle_button(ui, title, subtitle, fill, hover, !self.dpi_busy) {
                        if running {
                            self.stop_dpi();
                        } else {
                            self.start_dpi();
                        }
                    }

                    ui.add_space(12.0);
                    let (state_text, state_color) = if self.dpi_busy {
                        (
                            "Проверка доступа и подбор стратегии…".to_string(),
                            ACCENT,
                        )
                    } else if running && active {
                        (
                            format!(
                                "Обход активен · {}",
                                dpi_status
                                    .as_ref()
                                    .map(|s| s.strategy.clone())
                                    .unwrap_or_default()
                            ),
                            SUCCESS,
                        )
                    } else if running {
                        (
                            "Прямой доступ работает — обход не требуется".to_string(),
                            ACCENT,
                        )
                    } else {
                        ("Обход выключен".to_string(), MUTED)
                    };
                    ui.colored_label(
                        state_color,
                        egui::RichText::new(state_text).strong().size(15.0),
                    );

                    if let Some(status) = &dpi_status {
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Прямой доступ: {} · ClientHello: {} · изменено: {} · QUIC: {} · UDP-застой: {} · перепроб: {} · ошибок: {}",
                                if status.direct_available { "есть" } else { "нет" },
                                status.stats.client_hellos,
                                status.stats.packets_modified,
                                status.stats.quic_blocked,
                                status.stats.udp_stalled,
                                status.stats.stall_reprobes,
                                status.stats.errors
                            ))
                            .size(13.0)
                            .color(MUTED),
                        );
                        if let Some(error) = &status.error {
                            ui.colored_label(DANGER, error);
                        }
                        if !status.available {
                            ui.colored_label(DANGER, "WinDivert недоступен");
                        }
                    }
                    if !self.dpi_busy
                        && !self.dpi_message.is_empty()
                        && self.dpi_message != "Движок остановлен"
                    {
                        ui.add_space(4.0);
                        ui.colored_label(MUTED, &self.dpi_message);
                    }
                    if self.tray.is_some() {
                        ui.add_space(6.0);
                        ui.colored_label(
                            MUTED,
                            "Закрытие окна сворачивает программу в трей — обход продолжает \
                             работать. Полный выход — «Выход» в меню иконки в трее. После \
                             включения или выключения обхода перезапустите браузер.",
                        );
                    }

                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Разделы")
                            .size(13.0)
                            .color(MUTED),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let tile_width = 208.0_f32;
                        let gap = 10.0_f32;
                        let total = tile_width * NAV.len() as f32 + gap * (NAV.len() as f32 - 1.0);
                        let available = ui.available_width();
                        if available > total {
                            ui.add_space((available - total) / 2.0);
                        }
                        ui.spacing_mut().item_spacing.x = gap;
                        for (title, target, hint) in NAV {
                            let button = egui::Button::new(
                                egui::RichText::new(format!("{title}\n{hint}"))
                                    .size(13.5)
                                    .color(TEXT),
                            )
                            .fill(SURFACE)
                            .min_size(egui::Vec2::new(tile_width, 56.0));
                            if ui.add(button).clicked() {
                                self.tab = target;
                            }
                        }
                    });

                    ui.add_space(16.0);
                    ui.colored_label(
                        MUTED,
                        "Закрытие окна сворачивает программу в трей: обход и DNS-служба \
                         продолжают работать. Для полного выхода используйте меню \
                         иконки в трее → «Выход».",
                    );
                    ui.add_space(6.0);
                    ui.colored_label(
                        MUTED,
                        "Обход DPI — это не VPN и не обход блокировок по IP: он помогает \
                         при фильтрации TLS по имени сайта (SNI). Требуются права \
                         администратора и файлы WinDivert.dll + WinDivert64.sys рядом с exe.",
                    );
                    if !backend_available() {
                        ui.colored_label(
                            DANGER,
                            "WinDivert.dll не найден: обход DPI недоступен на этой платформе.",
                        );
                    }
                    ui.add_space(8.0);
                });
            });
    }

    /// DNS page: local DNS service, its metrics and the system DNS settings.
    fn tab_dns(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading("Служба DNS");
                ui.label(format!(
                    "Апстримов в пуле: {} (строгий режим: {})",
                    self.config.resolver.endpoints.len(),
                    if self.config.policy.strict {
                        "включён"
                    } else {
                        "выключен"
                    }
                ));

                let service_state: (String, bool) = match &self.running {
                    None => ("Остановлена".to_string(), false),
                    Some(handle) => match handle.status() {
                        Ok(addr) => (format!("Работает на {addr}"), true),
                        Err(message) if message == "starting" => ("Запускается…".to_string(), true),
                        Err(message) => (format!("Ошибка: {message}"), false),
                    },
                };
                ui.horizontal(|ui| {
                    ui.label("Состояние службы:");
                    ui.colored_label(
                        if service_state.1 {
                            SUCCESS
                        } else {
                            DANGER
                        },
                        service_state.0,
                    );
                });
                ui.add_space(6.0);
                let start_button = egui::Button::new(
                    egui::RichText::new("Запустить DNS")
                        .size(16.0)
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(ACCENT)
                .min_size(egui::Vec2::new(220.0, 42.0));
                let stop_button = egui::Button::new(
                    egui::RichText::new("Остановить")
                        .size(16.0)
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(DANGER)
                .min_size(egui::Vec2::new(180.0, 42.0));
                let check_button = egui::Button::new(
                    egui::RichText::new("Проверить резолверы").size(15.0),
                )
                .min_size(egui::Vec2::new(200.0, 42.0));
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.running.is_none(), start_button)
                        .clicked()
                    {
                        self.start_service();
                    }
                    if ui
                        .add_enabled(self.running.is_some(), stop_button)
                        .clicked()
                    {
                        self.stop_service();
                    }
                    if ui.add(check_button).clicked() {
                        self.refresh_resolvers();
                    }
                });
                ui.separator();

                if let Some(handle) = self.running.clone() {
                    let metrics = handle.metrics_snapshot();
                    egui::Grid::new("metrics").num_columns(2).show(ui, |ui| {
                        grid_row(ui, "Запросов", &metrics.queries.to_string());
                        grid_row(ui, "UDP / TCP", &format!("{} / {}", metrics.udp, metrics.tcp));
                        grid_row(ui, "Кэш: попадания", &format!("{} ({:.0}%)", metrics.cache_hits, metrics.hit_ratio()));
                        grid_row(ui, "Кэш: записи", &metrics.cache_entries.to_string());
                        grid_row(
                            ui,
                            "Кэш: вытеснено",
                            &metrics.cache_evictions.to_string(),
                        );
                        grid_row(ui, "Ошибок апстрима", &metrics.upstream_errors.to_string());
                        grid_row(ui, "Отклонено запросов", &(metrics.refused + metrics.invalid).to_string());
                        grid_row(
                            ui,
                            "DNSSEC (secure / insecure / bogus)",
                            &format!(
                                "{} / {} / {}",
                                metrics.dnssec_secure, metrics.dnssec_insecure, metrics.dnssec_bogus
                            ),
                        );
                        grid_row(ui, "Активных запросов", &metrics.active.to_string());
                        grid_row(
                            ui,
                            "Аптайм",
                            &metrics
                                .uptime_seconds
                                .map(format_duration)
                                .unwrap_or_else(|| "—".to_string()),
                        );
                    });
                } else {
                    ui.label("Служба не запущена. Нажмите «Запустить DNS».");
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(6.0);
                self.system_dns_section(ui);

                ui.add_space(10.0);
                ui.separator();
                ui.colored_label(
                    MUTED,
                    "DoH/DoT шифруют только участок до резолвера. Это не VPN: обход блокировок по IP не выполняется.",
                );
            });
    }

    fn tab_settings(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
        ui.heading("Настройки");
        ui.label(&format!("Файл: {}", self.config_path.display()));
        ui.add_space(4.0);
        egui::Grid::new("settings").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            ui.label("Адрес прослушивания");
            ui.text_edit_singleline(&mut self.config.server.bind);
            ui.end_row();

            ui.label("Таймаут запроса, мс");
            ui.add(egui::DragValue::new(&mut self.config.server.request_timeout_ms).range(200..=60000));
            ui.end_row();

            ui.label("Параллельных запросов");
            ui.add(egui::DragValue::new(&mut self.config.server.max_parallel).range(1..=4096));
            ui.end_row();

            ui.label("Кэш: потолок TTL, с");
            ui.add(egui::DragValue::new(&mut self.config.server.cache_ttl_seconds).range(0..=86400));
            ui.end_row();

            ui.label("Кэш: negative TTL, с");
            ui.add(egui::DragValue::new(&mut self.config.server.negative_ttl_seconds).range(1..=3600));
            ui.end_row();

            ui.label("Кэш: записей");
            ui.add(egui::DragValue::new(&mut self.config.server.max_cache_entries).range(1..=100000));
            ui.end_row();

            ui.label("UDP");
            ui.checkbox(&mut self.config.server.udp_enabled, "включён");
            ui.end_row();

            ui.label("TCP");
            ui.checkbox(&mut self.config.server.tcp_enabled, "включён");
            ui.end_row();

            ui.label("Журналировать запросы");
            ui.checkbox(&mut self.config.server.log_queries, "записывать имена в журнал");
            ui.end_row();

            ui.label("Строгий режим");
            ui.checkbox(&mut self.config.policy.strict, "без plaintext fallback");
            ui.end_row();

            ui.label("Backoff, с");
            ui.add(egui::DragValue::new(&mut self.config.policy.max_backoff_seconds).range(1..=3600));
            ui.end_row();

            ui.label("Watchdog, с");
            ui.add(
                egui::DragValue::new(&mut self.config.system_dns.watchdog_interval_seconds)
                    .range(1..=300),
            );
            ui.end_row();

            ui.label("Восстановление DNS при выходе");
            ui.checkbox(&mut self.config.system_dns.restore_on_exit, "включено");
            ui.end_row();

            ui.label("DNSSEC");
            egui::ComboBox::from_id_salt("dnssec-mode")
                .selected_text(self.config.dnssec.mode.as_str())
                .show_ui(ui, |ui| {
                    for mode in ["off", "validate", "upgrade"] {
                        ui.selectable_value(&mut self.config.dnssec.mode, mode.to_string(), mode);
                    }
                });
            ui.end_row();
        });

        ui.add_space(8.0);
        ui.label("Апстримы DNS — по одному на строку (https://…, dot://host:853):");
        if self.endpoints_text.is_empty() {
            self.endpoints_text = self.config.resolver.endpoints.join("\n");
        }
        ui.add(
            egui::TextEdit::multiline(&mut self.endpoints_text)
                .desired_rows(5)
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Сохранить настройки").clicked() {
                if self.running.is_some() {
                    self.status = "Остановите службу перед сохранением".to_string();
                } else {
                    self.save_config();
                }
            }
            if ui.button("Сбросить к значениям по умолчанию").clicked() {
                self.config = Config::default();
                self.endpoints_text = self.config.resolver.endpoints.join("\n");
                self.dpi_ports_text = self
                    .config
                    .dpi
                    .ports
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                self.dpi_hosts_text = self.config.dpi.hosts.join("\n");
                self.status = "Восстановлены значения по умолчанию (не сохранены)".to_string();
            }
        });

        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        ui.heading("Обход DPI");
        egui::Grid::new("dpi-settings")
            .num_columns(2)
            .spacing([16.0, 8.0])
            .show(ui, |ui| {
                ui.label("Режим");
                egui::ComboBox::from_id_salt("dpi-mode")
                    .selected_text(&self.config.dpi.mode)
                    .show_ui(ui, |ui| {
                        for mode in ["smart", "auto", "manual"] {
                            ui.selectable_value(&mut self.config.dpi.mode, mode.to_string(), mode);
                        }
                    });
                ui.end_row();

                ui.label("Стратегия");
                egui::ComboBox::from_id_salt("dpi-strategy")
                    .selected_text(&self.config.dpi.strategy)
                    .show_ui(ui, |ui| {
                        for strategy in [
                            "auto",
                            "disorder",
                            "disorder2",
                            "fake-badsum",
                            "fake-badseq",
                            "fake-badseq-split",
                            "fake-badseq-disorder",
                            "fake-md5sig",
                            "fake-md5sig-split",
                            "fake-md5sig-disorder",
                            "fake-noack",
                            "fake-split",
                            "fake-disorder",
                            "fake",
                            "fake-ts",
                            "fake-ts-split",
                            "fake-ts-disorder",
                            "fake-tlsrec",
                            "tlsrec",
                            "seqovl",
                            "seqovl-disorder",
                            "multisplit",
                            "oob",
                            "split",
                            "split2",
                            "split1",
                            "none",
                        ] {
                            ui.selectable_value(
                                &mut self.config.dpi.strategy,
                                strategy.to_string(),
                                strategy,
                            );
                        }
                    });
                ui.end_row();

                ui.label("Порты (пусто — все TCP)");
                ui.text_edit_singleline(&mut self.dpi_ports_text);
                ui.end_row();

                ui.label("TTL фиктивного пакета");
                ui.add(egui::DragValue::new(&mut self.config.dpi.fake_ttl).range(1..=64));
                ui.end_row();

                ui.label("Позиция разрыва");
                ui.add(
                    egui::DragValue::new(&mut self.config.dpi.split_position).range(1..=2048),
                );
                ui.end_row();

                ui.label("Хост проверки");
                ui.text_edit_singleline(&mut self.config.dpi.probe_host);
                ui.end_row();

                ui.label("Интервал проверки, с");
                ui.add(
                    egui::DragValue::new(&mut self.config.dpi.check_interval_seconds)
                        .range(5..=3600),
                );
                ui.end_row();

                ui.label("Блокировать QUIC (UDP 443)");
                ui.checkbox(
                    &mut self.config.dpi.block_quic,
                    "чтобы браузер перешёл на TCP",
                );
                ui.end_row();
            });

        ui.add_space(4.0);
        ui.colored_label(
            MUTED,
            "В режимах smart и auto для каждого домена (SNI) автоматически \
             подбирается рабочая техника за ~1 секунду: доступные напрямую сайты \
             не трогаются, для заблокированных параллельно проверяются fake с \
             фейковым ClientHello для www.google.com (badseq с большим сдвигом, \
             badsum, md5sig, ts, низкий TTL; фейк строится из ClientHello браузера \
             и сохраняет его TLS-отпечаток), fake+split2 / fake+disorder2 (разрыв \
             после 1–2 байт TLS-записи), tlsrec (handshake в двух TLS-записях), \
             seqovl (перекрытие сегментов), multisplit, oob и другие комбинации. \
             Если быстрый подбор не подтвердил стратегию, применяется техника, \
             обязательно делящая настоящий ClientHello (обычно fake+split2 с \
             badseq): чистый фейк, выученный для другого домена, в резерв не \
             берётся. В журнале для заблокированного хоста пишется причина \
             прямого теста (адрес недоступен / сервер не ответил / рукопожатие \
             не завершено), а фоновая проба продолжает искать до 5 секунд и при \
             успехе повторно отправляет ClientHello. Найденная \
             стратегия запоминается в dpi-cache.toml рядом с конфигом и \
             применяется сразу после перезапуска — без новой настройки. \
             Содержимое настоящего ClientHello не меняется, поэтому \
             TLS-рукопожатие (включая TLS 1.3) остаётся целым. Набор техник \
             включает фрагментацию IP-пакетов (ipfrag), fake-ttl-split/disorder \
             и fake-badseq-tlsrec. В ручном режиме \
              выбранная стратегия применяется ко всем доменам. Порты: пусто — все \
              TCP-порты (браузеры, игры, приложения). Перехватываются также \
              UDP-порты голоса Discord (19294–19344 — Cloudflare edge, и \
              50000–50099) и игр (Steam, Xbox, Unreal и др.); при включённом \
              автодетекте — весь UDP в обе стороны, поэтому игровой/голосовой \
              поток на любом порту определяется автоматически. Голос на портах \
              вне списка распознаётся по DTLS/STUN/RTP. \
              Обход действует на IPv4 и IPv6. Автоматически определяется зависшее \
              соединение: если сервер не отвечает на ClientHello (видео не \
              грузится), хост перепробуется расширенным набором стратегий. \
              Застой UDP-пути только пишется в журнал: UDP никогда не дропается, \
              потому что у игр и голоса нет TCP-фолбэка. Перед рукопожатием \
              голоса (DTLS ClientHello / STUN IP-discovery) отправляются фейковые \
              QUIC Initial-пакеты (udp_fake), чтобы stateful DPI классифицировал \
              поток как обычный QUIC и пропустил настоящее рукопожатие; как \
              запасной вариант доступна IP-фрагментация рукопожатия (udp_ipfrag). \
              Стратегия, подтверждённая \
              реальным трафиком браузера, сохраняется в кэш автоматически.",
        );
        ui.add_space(4.0);
        ui.label("Домены (SNI), по одному на строку. Пусто — все домены:");
        ui.add(
            egui::TextEdit::multiline(&mut self.dpi_hosts_text)
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Сохранить параметры обхода").clicked() {
                self.save_dpi_config();
            }
            if ui.button("Сбросить кэш стратегий").clicked() {
                self.clear_strategy_cache();
            }
        });
        ui.add_space(4.0);
        ui.colored_label(
            MUTED,
            "Сохранение применяется сразу: если обход включён, движок перезапускается \
             с новыми параметрами.",
        );
        ui.add_space(8.0);
            });
    }

    fn tab_diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.heading("Диагностика");
        ui.horizontal(|ui| {
            ui.label("Домен");
            ui.text_edit_singleline(&mut self.domain);
            if ui
                .add_enabled(!self.busy, egui::Button::new("Проверить"))
                .clicked()
            {
                self.check_domain();
            }
            if ui
                .add_enabled(!self.busy, egui::Button::new("Связность"))
                .clicked()
            {
                self.check_connectivity();
            }
            if ui
                .add_enabled(!self.busy, egui::Button::new("Резолверы"))
                .clicked()
            {
                self.refresh_resolvers();
            }
            if ui
                .add_enabled(!self.busy, egui::Button::new("DNSSEC"))
                .clicked()
            {
                self.check_dnssec();
            }
        });
        ui.separator();

        if self.busy {
            ui.spinner();
            ui.label("Выполняется проверка…");
        }

        if let Some(report) = self.domain_report.clone() {
            ui.add_space(6.0);
            ui.strong(format!("{} — {}", report.name, report.verdict.label()));
            ui.label(report.verdict.description());
            ui.label(format!(
                "Тип запроса: {}, адресов получено: {}",
                crate::dns::type_name(report.qtype),
                report.address_list()
            ));
            if !report.addresses.is_empty() {
                ui.label(format!(
                    "Адреса: {}",
                    report
                        .addresses
                        .iter()
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            ui.add_space(4.0);
            egui::Grid::new("domain-outcomes")
                .num_columns(4)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Резолвер");
                    ui.strong("Статус");
                    ui.strong("Задержка");
                    ui.strong("Адреса");
                    ui.end_row();
                    for outcome in &report.outcomes {
                        ui.label(&outcome.endpoint);
                        let color = match outcome.error {
                            Some(_) => egui::Color32::LIGHT_RED,
                            None if outcome.rcode == 0 => egui::Color32::LIGHT_GREEN,
                            None => egui::Color32::YELLOW,
                        };
                        ui.colored_label(color, outcome.status());
                        ui.label(format!("{} мс", outcome.latency_ms));
                        ui.label(
                            outcome
                                .addresses
                                .iter()
                                .map(|ip| ip.to_string())
                                .collect::<Vec<_>>()
                                .join(", "),
                        );
                        ui.end_row();
                    }
                });
            for note in &report.notes {
                ui.label(format!("• {note}"));
            }
        }

        if let Some((domain, status, reason)) = self.dnssec_report.clone() {
            ui.add_space(6.0);
            let color = match status {
                ValidationStatus::Secure => egui::Color32::LIGHT_GREEN,
                ValidationStatus::Insecure => egui::Color32::YELLOW,
                ValidationStatus::Bogus => egui::Color32::LIGHT_RED,
                ValidationStatus::Skipped => egui::Color32::GRAY,
            };
            ui.strong("DNSSEC");
            ui.horizontal(|ui| {
                ui.label(&domain);
                ui.colored_label(color, status.label());
            });
            ui.label(&reason);
        }

        if let Some(report) = self.connectivity.clone() {
            ui.add_space(10.0);
            ui.strong("Связность");
            egui::Grid::new("connectivity")
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for probe in &report.probes {
                        let color = match probe.state {
                            ProbeState::Ok => egui::Color32::LIGHT_GREEN,
                            ProbeState::Failed => egui::Color32::LIGHT_RED,
                        };
                        ui.colored_label(color, probe.name.clone());
                        ui.label(probe.detail.clone());
                        ui.label(
                            probe
                                .latency_ms
                                .map(|ms| format!("{ms} мс"))
                                .unwrap_or_else(|| "—".to_string()),
                        );
                        ui.end_row();
                    }
                });
        }

        if !self.resolvers.is_empty() {
            ui.add_space(10.0);
            ui.strong("Состояние апстримов");
            egui::Grid::new("resolver-health")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    for entry in &self.resolvers {
                        ui.colored_label(
                            if entry.healthy {
                                egui::Color32::LIGHT_GREEN
                            } else {
                                egui::Color32::LIGHT_RED
                            },
                            entry.endpoint.clone(),
                        );
                        ui.label(if entry.encrypted { "шифрование" } else { "plaintext" });
                        ui.label(
                            entry
                                .last_latency_ms
                                .map(|ms| format!("{ms} мс"))
                                .unwrap_or_else(|| "—".to_string()),
                        );
                        ui.label(format!(
                            "ошибок: {} (подряд: {})",
                            entry.errors, entry.consecutive_failures
                        ));
                        if entry.backoff_seconds > 0 {
                            ui.label(format!("backoff {} с", entry.backoff_seconds));
                        } else {
                            ui.label("—");
                        }
                        ui.label(
                            entry
                                .last_error
                                .clone()
                                .unwrap_or_else(|| "—".to_string()),
                        );
                        ui.end_row();
                    }
                });
        }
    }

    fn system_dns_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Системный DNS");
        let manager = self.system_dns_manager();
        if !manager.is_supported() {
            ui.colored_label(egui::Color32::YELLOW, "Платформа не поддерживается.");
            return;
        }
        if !manager.has_privileges() {
            ui.colored_label(
                egui::Color32::YELLOW,
                "Нет прав на изменение системных настроек. Запустите Obscura от администратора.",
            );
        }
        ui.label(&format!("Файл снимка: {}", manager.state_path().display()));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Показать текущие DNS").clicked() {
                match manager.read_current() {
                    Ok(interfaces) => {
                        self.sysdns_message = if interfaces.is_empty() {
                            "Системные DNS не настроены".to_string()
                        } else {
                            interfaces
                                .iter()
                                .map(|i| format!("{}: {}", i.name, i.addresses.join(", ")))
                                .collect::<Vec<_>>()
                                .join(" | ")
                        };
                        if let Ok(addr) = self.config.socket_addr() {
                            self.leak_report = Some(manager.leak_report(addr.ip()));
                        }
                    }
                    Err(error) => self.sysdns_message = format!("Ошибка: {error}"),
                }
            }
            let enabled = manager.has_privileges() && self.running.is_some();
            if ui
                .add_enabled(enabled, egui::Button::new("Применить к системе"))
                .clicked()
            {
                self.apply_system_dns();
            }
            if ui
                .add_enabled(manager.has_snapshot(), egui::Button::new("Восстановить"))
                .clicked()
            {
                self.restore_system_dns();
            }
        });
        if let Some(report) = self.leak_report.clone() {
            let color = match report.state {
                crate::sysdns::LeakState::Protected => egui::Color32::LIGHT_GREEN,
                crate::sysdns::LeakState::Mixed => egui::Color32::YELLOW,
                crate::sysdns::LeakState::Leaking => egui::Color32::LIGHT_RED,
                crate::sysdns::LeakState::Unknown => egui::Color32::GRAY,
            };
            ui.add_space(4.0);
            ui.colored_label(color, format!("Защита от утечек DNS: {}", report.state.label()));
            if !report.local.is_empty() {
                ui.label(format!("  через прокси: {}", report.local.join(", ")));
            }
            if !report.external.is_empty() {
                ui.label(format!("  в обход прокси: {}", report.external.join(", ")));
            }
            ui.label(format!("  {}", report.detail));
        }
        if !self.sysdns_message.is_empty() {
            ui.add_space(6.0);
            ui.label(&self.sysdns_message);
        }
        ui.separator();
        ui.colored_label(
            egui::Color32::GRAY,
            "Кнопка «Применить» доступна только при запущенной службе: watchdog вернёт исходные \
             настройки, если прокси перестанет отвечать. После аварии снимок восстанавливается \
             кнопкой «Восстановить» или командой `obscura-local dns recover`.",
        );
        if manager.has_snapshot() {
            if let Ok(snapshot) = manager.read_snapshot() {
                let stale = manager.snapshot_is_stale().unwrap_or(false);
                if stale {
                    ui.colored_label(
                        egui::Color32::LIGHT_RED,
                        format!(
                            "Устаревший снимок: адрес {}, интерфейсов: {}. Прокси не отвечает — \
                             нажмите «Восстановить» или выполните `obscura-local dns recover`.",
                            snapshot.applied_address,
                            snapshot.interfaces.len()
                        ),
                    );
                } else {
                    ui.label(format!(
                        "Активный снимок: адрес {}, интерфейсов: {}",
                        snapshot.applied_address,
                        snapshot.interfaces.len()
                    ));
                }
            }
        }
    }

    fn tab_log(&mut self, ui: &mut egui::Ui) {
        ui.heading("Журнал");
        ui.horizontal(|ui| {
            if ui.button("Очистить").clicked() {
                self.logger.clear();
            }
            if ui.button("Обновить").clicked() {}
        });
        ui.separator();
        let events: Vec<Event> = self.logger.events();
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("log").num_columns(3).show(ui, |ui| {
                    for event in events.iter().rev() {
                        let color = match event.level {
                            Level::Info => egui::Color32::GRAY,
                            Level::Warn => egui::Color32::YELLOW,
                            Level::Error => egui::Color32::LIGHT_RED,
                        };
                        ui.colored_label(color, event.timestamp());
                        ui.colored_label(color, event.level.label());
                        ui.label(&event.message);
                        ui.end_row();
                    }
                });
            });
    }
}

fn grid_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(label);
    ui.label(value);
    ui.end_row();
}


fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours} ч {minutes} мин")
    } else if minutes > 0 {
        format!("{minutes} мин {secs} с")
    } else {
        format!("{secs} с")
    }
}

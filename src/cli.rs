//! Command line interface: service control, resolution, diagnostics, system DNS.

use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::core::CoreController;
use crate::diagnostics::ProbeState;
use crate::dns;
use crate::logging::Logger;
use crate::resolver::ResolverPool;
use crate::server;
use crate::sysdns::{SystemDns, Watchdog};

#[derive(Clone, Debug)]
pub enum Command {
    Gui {
        config: Option<PathBuf>,
    },
    Serve(ServeArgs),
    Resolve {
        name: String,
        qtype: String,
        config: Option<PathBuf>,
    },
    Check {
        domain: Option<String>,
        config: Option<PathBuf>,
    },
    Resolvers {
        config: Option<PathBuf>,
    },
    Dnssec {
        domain: String,
        qtype: String,
        config: Option<PathBuf>,
    },
    Dns {
        action: DnsAction,
        config: Option<PathBuf>,
    },
    Dpi {
        action: DpiAction,
        config: Option<PathBuf>,
    },
    Version,
    Help,
}

#[derive(Clone, Debug)]
pub struct ServeArgs {
    pub config: Option<PathBuf>,
    pub bind: Option<String>,
    pub system_dns: bool,
    pub log_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsAction {
    Status,
    Enable,
    Disable,
    Recover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpiAction {
    Status,
    Run,
    Test,
    On,
    Off,
}

impl Command {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut config = None;
        let mut bind = None;
        let mut system_dns = false;
        let mut log_file = None;
        let mut positional: Vec<String> = Vec::new();

        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--config" | "-c" => {
                    index += 1;
                    config = Some(PathBuf::from(args.get(index).context("--config requires a value")?));
                }
                "--bind" | "-b" => {
                    index += 1;
                    bind = Some(args.get(index).context("--bind requires a value")?.clone());
                }
                "--log-file" => {
                    index += 1;
                    log_file = Some(PathBuf::from(args.get(index).context("--log-file requires a value")?));
                }
                "--system-dns" => system_dns = true,
                "--help" | "-h" | "help" => return Ok(Command::Help),
                "--version" | "-V" | "version" => return Ok(Command::Version),
                other => {
                    if other.starts_with('-') {
                        bail!("unknown option '{other}'");
                    }
                    positional.push(other.to_string());
                }
            }
            index += 1;
        }

        let mut iter = positional.into_iter();
        match iter.next().as_deref() {
            None | Some("gui") => Ok(Command::Gui { config }),
            Some("serve") => Ok(Command::Serve(ServeArgs {
                config,
                bind,
                system_dns,
                log_file,
            })),
            Some("resolve") => {
                let name = iter.next().context("usage: obscura-local resolve <name> [type]")?;
                let qtype = iter.next().unwrap_or_else(|| "A".to_string());
                Ok(Command::Resolve { name, qtype, config })
            }
            Some("check") => Ok(Command::Check {
                domain: iter.next(),
                config,
            }),
            Some("resolvers") => Ok(Command::Resolvers { config }),
            Some("dnssec") => {
                let domain = iter.next().context("usage: obscura-local dnssec <domain> [type]")?;
                let qtype = iter.next().unwrap_or_else(|| "A".to_string());
                Ok(Command::Dnssec {
                    domain,
                    qtype,
                    config,
                })
            }
            Some("dns") => {
                let action = match iter.next().as_deref() {
                    None | Some("status") => DnsAction::Status,
                    Some("enable") | Some("apply") => DnsAction::Enable,
                    Some("disable") | Some("restore") => DnsAction::Disable,
                    Some("recover") => DnsAction::Recover,
                    Some(other) => bail!("unknown dns action '{other}'"),
                };
                Ok(Command::Dns { action, config })
            }
            Some("dpi") => {
                let action = match iter.next().as_deref() {
                    None | Some("status") => DpiAction::Status,
                    Some("run") | Some("start") => DpiAction::Run,
                    Some("test") | Some("probe") => DpiAction::Test,
                    Some("on") | Some("enable") => DpiAction::On,
                    Some("off") | Some("disable") => DpiAction::Off,
                    Some(other) => bail!("unknown dpi action '{other}'"),
                };
                Ok(Command::Dpi { action, config })
            }
            Some(other) => bail!("unknown command '{other}'"),
        }
    }

    /// Execute the command. Blocking; creates its own tokio runtime when needed.
    pub fn execute(self) -> Result<()> {
        match self {
            Command::Gui { config } => crate::gui::run(config),
            Command::Version => {
                println!("obscura-local {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            Command::Help => {
                print_help();
                Ok(())
            }
            Command::Serve(args) => serve(args),
            Command::Resolve { name, qtype, config } => resolve(&name, &qtype, config.as_deref()),
            Command::Check { domain, config } => check(domain.as_deref(), config.as_deref()),
            Command::Resolvers { config } => resolvers(config.as_deref()),
            Command::Dnssec {
                domain,
                qtype,
                config,
            } => dnssec(&domain, &qtype, config.as_deref()),
            Command::Dns { action, config } => system_dns(action, config.as_deref()),
            Command::Dpi { action, config } => dpi_command(action, config.as_deref()),
        }
    }
}

fn print_help() {
    println!(
        r#"Obscura Local {} — encrypted DNS proxy

Использование:
  obscura-local                            графическая панель
  obscura-local gui [--config PATH]        графическая панель
  obscura-local serve [опции]              запустить DNS-сервис
  obscura-local resolve <name> [type]      разрешить имя через DoH/DoT
  obscura-local check [domain]             диагностика DNS и сети
  obscura-local dnssec <domain> [type]     проверить DNSSEC домена
  obscura-local resolvers                  состояние апстримов
  obscura-local dns status|enable|disable  управление системным DNS
  obscura-local dns recover                восстановить DNS из снимка после сбоя
  obscura-local dpi status|on|off|test|run обход DPI (локальная десинхронизация)
  obscura-local version | help

Опции:
  -c, --config PATH   файл конфигурации
  -b, --bind ADDR     адрес прослушивания для serve
      --system-dns    переключить системный DNS при запуске serve
      --log-file PATH записывать журнал в файл"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn load_config(path: Option<&Path>) -> Result<(Config, PathBuf)> {
    let path = Config::resolve_path(path);
    let config = Config::load(&path).with_context(|| format!("cannot load {}", path.display()))?;
    Ok((config, path))
}

fn logger_for(config_path: &Path, log_file: Option<&Path>) -> Logger {
    let logger = Logger::new(512);
    let target = log_file.map(PathBuf::from).unwrap_or_else(|| {
        config_path
            .parent()
            .map(|parent| parent.join("obscura.log"))
            .unwrap_or_else(|| PathBuf::from("obscura.log"))
    });
    logger.attach_file(target);
    logger
}

fn build_pool(config: &Config) -> Result<ResolverPool> {
    ResolverPool::new(
        config.resolver.endpoints.clone(),
        config.request_timeout(),
        config.max_backoff(),
        !config.policy.strict,
    )
}

fn qtype_from_str(value: &str) -> Result<u16> {
    let upper = value.to_ascii_uppercase();
    let code = match upper.as_str() {
        "A" => dns::TYPE_A,
        "AAAA" => dns::TYPE_AAAA,
        "CNAME" => dns::TYPE_CNAME,
        "NS" => dns::TYPE_NS,
        "SOA" => dns::TYPE_SOA,
        "PTR" => dns::TYPE_PTR,
        "TXT" => dns::TYPE_TXT,
        other => other.parse::<u16>().with_context(|| format!("invalid type '{other}'"))?,
    };
    Ok(code)
}

fn resolve(name: &str, qtype: &str, config_path: Option<&Path>) -> Result<()> {
    let (config, _) = load_config(config_path)?;
    let qtype = qtype_from_str(qtype)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;
    runtime.block_on(async move {
        let pool = build_pool(&config)?;
        let query = dns::build_query(0x1a2b, name, qtype);
        let answer = pool.resolve(&query).await.map_err(|e| anyhow::anyhow!(e))?;
        let message = dns::parse(&answer)?;
        println!("; {} {}", name, dns::type_name(qtype));
        println!(";; status: rcode {}", message.header.rcode());
        if let Some(question) = message.question() {
            println!(";; question: {} {}", question.name, dns::type_name(question.qtype));
        }
        for record in &message.answers {
            println!(
                "{}\t{}\t{}\tIN\t{}\t{}",
                record.name,
                record.ttl,
                dns::type_name(record.rtype),
                record.rclass,
                format_rdata(record.rtype, &record.data)
            );
        }
        if message.answers.is_empty() {
            println!(";; no answer records");
        }
        Ok(())
    })
}

fn format_rdata(rtype: u16, data: &[u8]) -> String {
    match rtype {
        dns::TYPE_A if data.len() == 4 => data
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join("."),
        dns::TYPE_AAAA if data.len() == 16 => {
            let mut groups = Vec::new();
            for chunk in data.chunks(2) {
                groups.push(format!("{:x}", u16::from_be_bytes([chunk[0], chunk[1]])));
            }
            groups.join(":")
        }
        _ => format!("{} bytes", data.len()),
    }
}

async fn run_check(config: &Config, config_path: &Path, domain: &str) -> Result<()> {
    let log = logger_for(config_path, None);
    let core = CoreController::new(config.clone(), state_file(config_path), log)?;
    println!("== Диагностика DNS ==");
    let report = core.check(domain, dns::TYPE_A).await;
    println!("Домен:        {}", report.name);
    println!("Вердикт:      {} — {}", report.verdict.label(), report.verdict.description());
    println!("Адреса:       {}", if report.addresses.is_empty() {
        "—".to_string()
    } else {
        report
            .addresses
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    });
    println!();
    println!("Резолверы:");
    for outcome in &report.outcomes {
        let detail = match &outcome.error {
            Some(error) => error.clone(),
            None => format!("{} ({} мс)", outcome.status(), outcome.latency_ms),
        };
        println!("  {:<45} {}", outcome.endpoint, detail);
    }
    if !report.notes.is_empty() {
        println!();
        println!("Замечания:");
        for note in &report.notes {
            println!("  - {note}");
        }
    }
    println!();
    println!("== Связность ==");
    let connectivity = core.diagnostics().connectivity().await;
    for probe in connectivity.probes {
        let state = match probe.state {
            ProbeState::Ok => "OK",
            ProbeState::Failed => "FAIL",
        };
        let latency = probe
            .latency_ms
            .map(|ms| format!("{ms} мс"))
            .unwrap_or_else(|| "—".to_string());
        println!("  [{state}] {:<34} {latency:>8}  {}", probe.name, probe.detail);
    }
    Ok(())
}

fn check(domain: Option<&str>, config_path: Option<&Path>) -> Result<()> {
    let (config, path) = load_config(config_path)?;
    let domain = domain.unwrap_or("example.com").to_string();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;
    runtime.block_on(run_check(&config, &path, &domain))
}

async fn run_resolvers(config: &Config) -> Result<()> {
    let pool = build_pool(config)?;
    let health = pool.health().await;
    println!("{:<45} {:<9} {:<9} {:<9} {}", "ENDPOINT", "STATUS", "OK", "ERR", "LATENCY");
    for entry in health {
        println!(
            "{:<45} {:<9} {:<9} {:<9} {}",
            entry.endpoint,
            if entry.healthy { "healthy" } else { "failing" },
            entry.successes,
            entry.errors,
            entry
                .last_latency_ms
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| "-".to_string())
        );
        if let Some(error) = &entry.last_error {
            println!("    └─ {error}");
        }
    }
    Ok(())
}

fn resolvers(config_path: Option<&Path>) -> Result<()> {
    let (config, _) = load_config(config_path)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;
    runtime.block_on(run_resolvers(&config))
}

async fn run_dnssec(config: &Config, domain: &str, qtype: &str) -> Result<()> {
    use crate::validation::{root_anchors, DnssecMode, ValidationStatus, Validator};

    let qtype = qtype_from_str(qtype)?;
    let pool = Arc::new(build_pool(config)?);
    // The CLI always validates regardless of the configured service mode, so
    // the command is useful even while the service runs with dnssec = "off".
    let validator = Validator::new(Arc::clone(&pool), DnssecMode::Validate, root_anchors());

    let query = dns::build_query_do(0x3c1d, domain, qtype);
    let answer = pool.resolve(&query).await.map_err(|e| anyhow::anyhow!(e))?;
    let message = dns::parse(&answer)?;

    println!("; {} {}", domain, dns::type_name(qtype));
    println!(";; status: rcode {}", message.header.rcode());

    let (status, reason) = validator.validate(&query, &answer).await?;
    let marker = match status {
        ValidationStatus::Secure => "secure",
        ValidationStatus::Insecure => "insecure (not signed)",
        ValidationStatus::Bogus => "bogus (validation failed)",
        ValidationStatus::Skipped => "skipped",
    };
    println!(";; dnssec: {} — {}", status.label(), marker);
    println!(";; reason: {reason}");
    Ok(())
}

fn dnssec(domain: &str, qtype: &str, config_path: Option<&Path>) -> Result<()> {
    let (config, _) = load_config(config_path)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;
    runtime.block_on(run_dnssec(&config, domain, qtype))
}

fn state_file(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|parent| parent.join("system-dns.toml"))
        .unwrap_or_else(|| PathBuf::from("system-dns.toml"))
}

fn dpi_cache_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|parent| parent.join("dpi-cache.toml"))
        .unwrap_or_else(|| PathBuf::from("dpi-cache.toml"))
}

fn system_dns(action: DnsAction, config_path: Option<&Path>) -> Result<()> {
    let (config, path) = load_config(config_path)?;
    let logger = logger_for(&path, None);
    let manager = Arc::new(SystemDns::new(state_file(&path), logger));
    if !manager.is_supported() {
        bail!("system DNS management is not supported on this platform");
    }
    match action {
        DnsAction::Status => {
            let current = manager.read_current()?;
            if current.is_empty() {
                println!("Системные DNS-серверы не настроены.");
            } else {
                println!("Текущие системные DNS:");
                for interface in &current {
                    println!(
                        "  {:<28} IPv{}: {}",
                        interface.name,
                        interface.family,
                        interface.addresses.join(", ")
                    );
                }
            }
            if manager.has_snapshot() {
                let snapshot = manager.read_snapshot()?;
                println!(
                    "\nObscura меняла системный DNS: да (адрес {}, снимок от {})",
                    snapshot.applied_address, snapshot.taken_at
                );
            } else {
                println!("\nObscura меняла системный DNS: нет");
            }
            let proxy = config.socket_addr()?.ip();
            let leak = manager.leak_report(proxy);
            println!(
                "\nЗащита от утечек DNS: {} (прокси {proxy})",
                leak.state.label()
            );
            if !leak.local.is_empty() {
                println!("  через прокси: {}", leak.local.join(", "));
            }
            if !leak.external.is_empty() {
                println!("  в обход прокси: {}", leak.external.join(", "));
            }
            println!("  {}", leak.detail);
            Ok(())
        }
        DnsAction::Enable => {
            let bind = config.socket_addr()?;
            if !manager.has_privileges() {
                bail!("запустите от администратора (Windows) или с sudo (Linux)");
            }
            let result = manager.apply(bind)?;
            println!("Системный DNS переключён на {bind}");
            println!("Изменено интерфейсов: {}", result.changed.join(", "));
            if !result.skipped.is_empty() {
                println!("Пропущено: {}", result.skipped.join(", "));
            }
            println!("Вернуть назад: obscura-local dns disable");
            Ok(())
        }
        DnsAction::Disable => {
            if !manager.has_snapshot() {
                println!("Снимок системных настроек отсутствует — менять нечего.");
                return Ok(());
            }
            let result = manager.restore()?;
            if result.changed.is_empty() {
                println!("Ничего не восстановлено: {}", result.skipped.join(", "));
            } else {
                println!("Системный DNS восстановлен: {}", result.changed.join(", "));
            }
            Ok(())
        }
        DnsAction::Recover => {
            if !manager.has_snapshot() {
                println!("Снимок системных настроек отсутствует — восстанавливать нечего.");
                return Ok(());
            }
            let snapshot = manager.read_snapshot()?;
            let stale = manager.snapshot_is_stale()?;
            if stale {
                println!(
                    "Найден устаревший снимок (адрес {}, прокси не отвечает). Восстанавливаю…",
                    snapshot.applied_address
                );
            } else {
                println!(
                    "Восстанавливаю системный DNS из снимка (адрес {})…",
                    snapshot.applied_address
                );
            }
            let result = manager.restore()?;
            if result.changed.is_empty() {
                println!("Ничего не восстановлено: {}", result.skipped.join(", "));
            } else {
                println!("Системный DNS восстановлен: {}", result.changed.join(", "));
                println!("Кэш DNS-резолвера сброшен.");
            }
            Ok(())
        }
    }
}

fn dpi_command(action: DpiAction, config_path: Option<&Path>) -> Result<()> {
    use crate::dpi::engine::{backend_available, DpiController};

    let (mut config, path) = load_config(config_path)?;
    let logger = logger_for(&path, None);
    match action {
        DpiAction::Status => {
            println!("== Обход DPI (локальная десинхронизация TLS) ==");
            println!(
                "Автозапуск:  {}",
                if config.dpi.enabled { "включён" } else { "выключен" }
            );
            println!("Режим:       {}", config.dpi.mode);
            println!("Стратегия:   {}", config.dpi.strategy);
            println!(
                "Порты:       {}",
                config
                    .dpi
                    .ports
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "Хосты:       {}",
                if config.dpi.hosts.is_empty() {
                    "все".to_string()
                } else {
                    config.dpi.hosts.join(", ")
                }
            );
            println!(
                "QUIC:        {}",
                if config.dpi.block_quic {
                    "блокируется (UDP 443 → браузер переходит на TCP)"
                } else {
                    "не трогаем"
                }
            );
            println!("Хост пробы:  {}", config.dpi.probe_host);
            println!(
                "Проверка:    каждые {} с",
                config.dpi.check_interval_seconds
            );
            println!(
                "WinDivert:   {}",
                if backend_available() {
                    "доступен"
                } else {
                    "не найден (нужен WinDivert.dll рядом с exe и права администратора)"
                }
            );
            Ok(())
        }
        DpiAction::On => {
            config.dpi.enabled = true;
            config.save(&path)?;
            println!("Автозапуск обхода DPI включён в {}.", path.display());
            Ok(())
        }
        DpiAction::Off => {
            config.dpi.enabled = false;
            config.save(&path)?;
            println!("Автозапуск обхода DPI выключен.");
            Ok(())
        }
        DpiAction::Test => {
            let direct = crate::dpi::engine::probe_host(
                &config.dpi.probe_host,
                std::time::Duration::from_millis(config.dpi.probe_timeout_ms),
            );
            println!(
                "Прямой доступ к {}: {}",
                config.dpi.probe_host,
                if direct { "есть" } else { "недоступен (нужен обход)" }
            );
            let controller =
                DpiController::start_with_cache(&config, logger, Some(dpi_cache_path(&path)))?;
            let status = controller.status();
            println!("Работающая стратегия: {}", controller.strategy().describe());
            println!(
                "Состояние: {}",
                if status.active {
                    "обход включён"
                } else {
                    "обход не требуется (прямой доступ работает)"
                }
            );
            Ok(())
        }
        DpiAction::Run => {
            let mut controller =
                DpiController::start_with_cache(&config, logger, Some(dpi_cache_path(&path)))?;
            let status = controller.status();
            println!(
                "Обход DPI запущен: {}. Состояние: {}. Остановка — Ctrl+C.",
                controller.strategy().describe(),
                if status.active {
                    "обход включён"
                } else {
                    "обход не требуется"
                }
            );
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("cannot build the tokio runtime")?;
            runtime.block_on(async {
                tokio::signal::ctrl_c().await.ok();
            });
            controller.stop();
            println!("Обход DPI остановлен.");
            Ok(())
        }
    }
}

fn serve(args: ServeArgs) -> Result<()> {
    let (mut config, path) = load_config(args.config.as_deref())?;
    if let Some(bind) = args.bind {
        config.server.bind = bind;
        config.validate()?;
    }
    let logger = logger_for(&path, args.log_file.as_deref());
    let bind: SocketAddr = config.socket_addr()?;

    // Start the DPI bypass engine alongside the DNS service when enabled.
    let _dpi_controller = if config.dpi.enabled {
        match crate::dpi::engine::DpiController::start_with_cache(
            &config,
            logger.clone(),
            Some(dpi_cache_path(&path)),
        ) {
            Ok(controller) => {
                let status = controller.status();
                println!(
                    "Обход DPI: {} ({})",
                    if status.active {
                        "активен"
                    } else {
                        "не требуется"
                    },
                    status.strategy
                );
                Some(controller)
            }
            Err(error) => {
                logger.warn(format!("DPI engine not started: {error}"));
                println!("Обход DPI не запущен: {error}");
                None
            }
        }
    } else {
        None
    };

    let manager = Arc::new(SystemDns::new(state_file(&path), logger.clone()));
    if config.is_loopback()? && !args.system_dns {
        println!(
            "Внимание: служба слушает только {bind}; системный DNS не переключается, \
             укажите его вручную или запустите с --system-dns."
        );
    }
    let mut watchdog: Option<Watchdog> = None;
    if args.system_dns {
        if !manager.is_supported() {
            bail!("system DNS integration is not supported on this platform");
        }
        if !manager.has_privileges() {
            bail!("administrator privileges are required for --system-dns");
        }
        let result = manager.apply(bind)?;
        println!("Системный DNS переключён на {bind}: {}", result.changed.join(", "));
        if config.system_dns.restore_on_exit {
            watchdog = Some(Watchdog::spawn(
                Arc::clone(&manager),
                bind,
                Duration::from_secs(config.system_dns.watchdog_interval_seconds.max(1)),
                3,
                logger.clone(),
            ));
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;

    let service_config = config.clone();
    let service_log = logger.clone();
    let outcome = runtime.block_on(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(server::StartResult::Err(
            "starting".to_string(),
        ));
        let metrics = Arc::new(server::Metrics::default());
        let mut task = tokio::spawn(async move {
            server::run(&service_config, service_log, stop_rx, ready_tx, metrics).await
        });

        match ready_rx.changed().await {
            Ok(()) => {}
            Err(_) => {
                let _ = stop_tx.send(true);
                let _ = task.await;
                bail!("DNS service did not report a startup state");
            }
        }
        match ready_rx.borrow().clone() {
            Ok(addr) => println!("Obscura Local слушает {addr}. Остановка — Ctrl+C."),
            Err(error) => {
                let _ = stop_tx.send(true);
                let _ = task.await;
                bail!("{error}");
            }
        }

        let joined = tokio::select! {
            result = &mut task => result,
            _ = tokio::signal::ctrl_c() => {
                println!("Остановка по Ctrl+C…");
                let _ = stop_tx.send(true);
                (&mut task).await
            }
        };
        match joined {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error),
            Err(error) => Err(anyhow::anyhow!("DNS service task failed: {error}")),
        }
    });

    let result = outcome;
    drop(watchdog);
    if args.system_dns && config.system_dns.restore_on_exit {
        match manager.restore() {
            Ok(restored) if !restored.changed.is_empty() => {
                println!("Системный DNS восстановлен: {}", restored.changed.join(", "));
            }
            Ok(_) => {}
            Err(error) => logger.error(format!("restore failed: {error}")),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_default_gui() {
        assert!(matches!(Command::parse(&args(&[])).unwrap(), Command::Gui { config: None }));
        assert!(matches!(
            Command::parse(&args(&["gui", "--config", "x.toml"])).unwrap(),
            Command::Gui { config: Some(_) }
        ));
    }

    #[test]
    fn parses_serve_options() {
        match Command::parse(&args(&["serve", "--bind", "127.0.0.1:53", "--system-dns"])).unwrap() {
            Command::Serve(args) => {
                assert_eq!(args.bind.as_deref(), Some("127.0.0.1:53"));
                assert!(args.system_dns);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_resolve_and_check() {
        match Command::parse(&args(&["resolve", "example.com", "AAAA"])).unwrap() {
            Command::Resolve { name, qtype, .. } => {
                assert_eq!(name, "example.com");
                assert_eq!(qtype, "AAAA");
            }
            other => panic!("unexpected {other:?}"),
        }
        match Command::parse(&args(&["check", "obscura.dev"])).unwrap() {
            Command::Check { domain, .. } => assert_eq!(domain.as_deref(), Some("obscura.dev")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_dns_actions() {
        assert!(matches!(
            Command::parse(&args(&["dns", "enable"])).unwrap(),
            Command::Dns { action: DnsAction::Enable, .. }
        ));
        assert!(matches!(
            Command::parse(&args(&["dns", "disable"])).unwrap(),
            Command::Dns { action: DnsAction::Disable, .. }
        ));
        assert!(matches!(
            Command::parse(&args(&["dns"])).unwrap(),
            Command::Dns { action: DnsAction::Status, .. }
        ));
        assert!(matches!(
            Command::parse(&args(&["dns", "recover"])).unwrap(),
            Command::Dns { action: DnsAction::Recover, .. }
        ));
    }

    #[test]
    fn parses_dnssec_command() {
        match Command::parse(&args(&["dnssec", "example.com", "AAAA"])).unwrap() {
            Command::Dnssec {
                domain, qtype, ..
            } => {
                assert_eq!(domain, "example.com");
                assert_eq!(qtype, "AAAA");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(Command::parse(&args(&["dnssec"])).is_err());
    }

    #[test]
    fn rejects_unknown_input() {
        assert!(Command::parse(&args(&["frobnicate"])).is_err());
        assert!(Command::parse(&args(&["--nope"])).is_err());
        assert!(Command::parse(&args(&["resolve"])).is_err());
    }

    #[test]
    fn parses_dpi_command() {
        let parsed = Command::parse(&args(&["dpi"])).unwrap();
        assert!(matches!(parsed, Command::Dpi { action: DpiAction::Status, .. }));

        let parsed = Command::parse(&args(&["dpi", "run"])).unwrap();
        assert!(matches!(parsed, Command::Dpi { action: DpiAction::Run, .. }));

        let parsed = Command::parse(&args(&["dpi", "test"])).unwrap();
        assert!(matches!(parsed, Command::Dpi { action: DpiAction::Test, .. }));

        let parsed = Command::parse(&args(&["dpi", "on"])).unwrap();
        assert!(matches!(parsed, Command::Dpi { action: DpiAction::On, .. }));

        let parsed = Command::parse(&args(&["dpi", "off"])).unwrap();
        assert!(matches!(parsed, Command::Dpi { action: DpiAction::Off, .. }));

        assert!(Command::parse(&args(&["dpi", "nope"])).is_err());
    }

    #[test]
    fn qtype_parsing() {
        assert_eq!(qtype_from_str("a").unwrap(), dns::TYPE_A);
        assert_eq!(qtype_from_str("aaaa").unwrap(), dns::TYPE_AAAA);
        assert_eq!(qtype_from_str("65").unwrap(), 65);
        assert!(qtype_from_str("nope").is_err());
    }

    #[test]
    fn formats_rdata() {
        assert_eq!(format_rdata(dns::TYPE_A, &[1, 2, 3, 4]), "1.2.3.4");
        assert_eq!(format_rdata(dns::TYPE_TXT, &[1, 2]), "2 bytes");
    }
}
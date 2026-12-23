use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{config::Config, diagnostics::Diagnostics, logging::Logger, resolver::ResolverPool, sysdns::SystemDns};

/// Core Controller: the central coordinator that owns and orchestrates all subsystems.
///
/// This is the single entry point for accessing the DNS resolver, diagnostics
/// engine and system DNS management. It provides a unified interface for the
/// CLI, GUI and future automation.
#[derive(Clone)]
pub struct CoreController {
    config: Arc<Config>,
    resolver: Arc<ResolverPool>,
    diagnostics: Arc<Diagnostics>,
    system_dns: Arc<SystemDns>,
    log: Logger,
}

impl CoreController {
    /// Create a new Core Controller from configuration and state file path.
    pub fn new(config: Config, state_file: PathBuf, log: Logger) -> Result<Self> {
        let resolver = Arc::new(ResolverPool::new(
            config.resolver.endpoints.clone(),
            config.request_timeout(),
            config.max_backoff(),
            !config.policy.strict,
        )?);
        let diagnostics = Arc::new(Diagnostics::new(
            (*resolver).clone(),
            config.request_timeout(),
        ));
        let system_dns = Arc::new(SystemDns::new(state_file, log.clone()));
        Ok(Self {
            config: Arc::new(config),
            resolver,
            diagnostics,
            system_dns,
            log,
        })
    }

    /// Run a diagnostics check on a domain.
    pub async fn check(&self, domain: &str, qtype: u16) -> crate::diagnostics::DomainReport {
        self.diagnostics.check_domain(domain, qtype).await
    }

    /// Get the diagnostics engine.
    pub fn diagnostics(&self) -> Arc<Diagnostics> {
        Arc::clone(&self.diagnostics)
    }

    // The accessors below round out the coordinator API for GUI and automation
    // integration. They are not wired into every CLI command yet, so they are
    // reserved rather than dead.
    #[allow(dead_code)]
    /// Get the resolver pool for direct queries.
    pub fn resolver(&self) -> Arc<ResolverPool> {
        Arc::clone(&self.resolver)
    }

    #[allow(dead_code)]
    /// Get the system DNS manager.
    pub fn system_dns(&self) -> Arc<SystemDns> {
        Arc::clone(&self.system_dns)
    }

    #[allow(dead_code)]
    /// Get the configuration.
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config)
    }

    #[allow(dead_code)]
    /// Get the logger.
    pub fn logger(&self) -> Logger {
        self.log.clone()
    }
}
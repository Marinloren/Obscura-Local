//! Desynchronisation strategies used by the DPI engine.

/// The kind of desynchronisation applied to a TLS ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategyKind {
    /// Pick a working strategy automatically by probing the target host.
    Auto,
    /// Split the ClientHello across two TCP segments.
    Split,
    /// Rewrite the SNI host name in alternating case (WwW.YoUtUbE.CoM).
    Case,
    /// Replace the SNI host name with an unknown name of the same length
    /// (`discord.com` -> `aaaaaaaaaaa`).
    Alias,
    /// Send a fake low-TTL packet before the real one.
    Fake,
    /// Do not modify anything.
    None,
}

/// A concrete strategy with its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strategy {
    pub kind: StrategyKind,
    /// Byte offset inside the TLS record used by [`StrategyKind::Split`].
    /// Zero means "automatic": split inside the SNI host name.
    pub position: usize,
    /// TTL used by the [`StrategyKind::Fake`].
    pub ttl: u8,
}

impl Strategy {
    /// The strategy with default parameters for a kind.
    pub fn new(kind: StrategyKind) -> Self {
        Self {
            kind,
            position: 0,
            ttl: 1,
        }
    }

    /// Parse a strategy from its textual form: `auto`, `split`, `fake`,
    /// `none`, optionally with parameters (`split:64`, `fake:2`).
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let (name, arg) = match raw.split_once(':') {
            Some((name, arg)) => (name.trim(), Some(arg.trim())),
            None => (raw.trim(), None),
        };
        let kind = match name.to_ascii_lowercase().as_str() {
            "auto" => StrategyKind::Auto,
            "split" | "split2" => StrategyKind::Split,
            "case" | "sni-case" | "snicase" | "mix" | "mixed" => StrategyKind::Case,
            "alias" | "sni-alias" | "replace" | "anon" => StrategyKind::Alias,
            "fake" | "fakedata" => StrategyKind::Fake,
            "none" | "off" => StrategyKind::None,
            other => anyhow::bail!("unknown dpi strategy '{other}'"),
        };
        let mut strategy = Self::new(kind);
        if let Some(value) = arg {
            let parsed: u32 = value
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid strategy parameter '{value}'"))?;
            match kind {
                StrategyKind::Split => strategy.position = parsed as usize,
                StrategyKind::Fake => strategy.ttl = parsed as u8,
                _ => {}
            }
        }
        Ok(strategy)
    }

    /// Human readable description shown in the UI and logs.
    pub fn describe(self) -> String {
        match self.kind {
            StrategyKind::Auto => "Автоподбор стратегии для каждого домена".to_string(),
            StrategyKind::Split if self.position == 0 => {
                "Разделение ClientHello внутри имени хоста (SNI)".to_string()
            }
            StrategyKind::Split => {
                format!("Разделение ClientHello на два сегмента (позиция {})", self.position)
            }
            StrategyKind::Case => "Смена регистра SNI (WwW.YoUtUbE.CoM)".to_string(),
            StrategyKind::Alias => "Подмена SNI на неизвестное имя той же длины".to_string(),
            StrategyKind::Fake => format!("Фиктивный пакет с TTL={}", self.ttl),
            StrategyKind::None => "Без модификации пакетов".to_string(),
        }
    }

    /// Whether this strategy modifies TLS ClientHello packets at all.
    #[allow(dead_code)]
    pub fn is_active(self) -> bool {
        !matches!(self.kind, StrategyKind::None)
    }

    /// Concrete strategies tried by the auto selector, in order.
    pub fn auto_order() -> Vec<Strategy> {
        vec![
            Strategy {
                kind: StrategyKind::Alias,
                position: 0,
                ttl: 1,
            },
            Strategy {
                kind: StrategyKind::Case,
                position: 0,
                ttl: 1,
            },
            Strategy {
                kind: StrategyKind::Split,
                position: 0,
                ttl: 1,
            },
            Strategy {
                kind: StrategyKind::Fake,
                position: 0,
                ttl: 1,
            },
            Strategy {
                kind: StrategyKind::Fake,
                position: 0,
                ttl: 2,
            },
            Strategy {
                kind: StrategyKind::Split,
                position: 16,
                ttl: 1,
            },
            Strategy {
                kind: StrategyKind::Split,
                position: 80,
                ttl: 1,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_kinds() {
        assert_eq!(Strategy::parse("auto").unwrap().kind, StrategyKind::Auto);
        assert_eq!(Strategy::parse("SPLIT").unwrap().kind, StrategyKind::Split);
        assert_eq!(Strategy::parse("case").unwrap().kind, StrategyKind::Case);
        assert_eq!(Strategy::parse("sni-case").unwrap().kind, StrategyKind::Case);
        assert_eq!(Strategy::parse("alias").unwrap().kind, StrategyKind::Alias);
        assert_eq!(Strategy::parse("sni-alias").unwrap().kind, StrategyKind::Alias);
        assert_eq!(Strategy::parse("fake").unwrap().kind, StrategyKind::Fake);
        assert_eq!(Strategy::parse("none").unwrap().kind, StrategyKind::None);
    }

    #[test]
    fn parses_parameters() {
        let split = Strategy::parse("split:64").unwrap();
        assert_eq!(split.kind, StrategyKind::Split);
        assert_eq!(split.position, 64);

        // Bare "split" means automatic position inside the SNI.
        assert_eq!(Strategy::parse("split").unwrap().position, 0);

        let fake = Strategy::parse("fake:3").unwrap();
        assert_eq!(fake.kind, StrategyKind::Fake);
        assert_eq!(fake.ttl, 3);
    }

    #[test]
    fn rejects_unknown() {
        assert!(Strategy::parse("magic").is_err());
        assert!(Strategy::parse("split:abc").is_err());
    }

    #[test]
    fn auto_order_is_non_empty_and_active() {
        let order = Strategy::auto_order();
        assert!(!order.is_empty());
        assert!(order.iter().all(|strategy| strategy.is_active()));
    }

    #[test]
    fn none_is_inactive() {
        assert!(!Strategy::new(StrategyKind::None).is_active());
        assert!(Strategy::new(StrategyKind::Split).is_active());
    }
}
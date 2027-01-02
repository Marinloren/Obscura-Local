//! Desynchronisation strategies used by the DPI engine.

/// The kind of desynchronisation applied to a TLS ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategyKind {
    /// Pick a working strategy automatically by probing the target host.
    Auto,
    /// Split the ClientHello across two TCP segments inside the SNI.
    Split,
    /// Split the ClientHello after the first TLS record byte.
    Split1,
    /// Split inside the SNI and send the second segment first.
    Disorder,
    /// Split after the first TLS record byte and send the second segment first.
    Disorder1,
    /// Legacy: rewrite the SNI host name in alternating case. Changes the
    /// ClientHello, so TLS 1.3 CertificateVerify fails — kept for manual use.
    Case,
    /// Legacy: replace the SNI host name with an unknown name of the same
    /// length. Changes the ClientHello, so TLS 1.3 CertificateVerify fails.
    Alias,
    /// Send a fake ClientHello (Google SNI) with a low TTL before the real
    /// one. The fake packet reaches the DPI but not the server.
    Fake,
    /// Send a fake ClientHello with a corrupted TCP checksum before the real
    /// one. The server drops it; the DPI usually sees it.
    FakeBadsum,
    /// Send a fake ClientHello with a sequence number outside the TCP window.
    FakeBadseq,
    /// Send a fake ClientHello without the TCP ACK flag.
    FakeDataNoAck,
    /// Send a fake ClientHello with an invalid TCP-MD5 signature option
    /// (`md5sig` fooling): the server drops it, the DPI parses the payload.
    FakeMd5Sig,
    /// Fake ClientHello followed by a split of the real one.
    FakeSplit,
    /// Fake ClientHello followed by a disorder split of the real one.
    FakeDisorder,
    /// Fake ClientHello (md5sig) followed by a split of the real one.
    FakeMd5SigSplit,
    /// Fake ClientHello (md5sig) followed by a disorder split of the real one.
    FakeMd5SigDisorder,
    /// Fake ClientHello with a shifted sequence number, then a split of the
    /// real one (zapret's `fake,split2` with `badseq` fooling).
    FakeBadseqSplit,
    /// Fake ClientHello with a shifted sequence number, then a disorder split
    /// of the real one.
    FakeBadseqDisorder,
    /// Split the ClientHello handshake into two TLS records (zapret's
    /// `tlsrec`): the handshake bytes are unchanged, so the TLS transcript
    /// stays intact, but a DPI that only parses the first TLS record loses
    /// the SNI.
    TlsRec,
    /// Split with overlapping segments (zapret's `seqovl`): the second segment
    /// repeats one byte of the first one, so a DPI reassembling by sequence
    /// number sees a contradiction while the server drops the duplicate.
    SeqOvl,
    /// Same as [`StrategyKind::SeqOvl`] but the overlapping second segment is
    /// sent first.
    SeqOvlDisorder,
    /// Split the ClientHello into many small segments (zapret's `multisplit`).
    MultiSplit,
    /// Send the first ClientHello byte as an urgent (OOB) segment before the
    /// rest (zapret's `oob`).
    Oob,
    /// Fake ClientHello with a stale TCP timestamp option (`ts` fooling).
    FakeTs,
    /// Fake ClientHello (ts) followed by a split of the real one.
    FakeTsSplit,
    /// Fake ClientHello (ts) followed by a disorder split of the real one.
    FakeTsDisorder,
    /// Fake ClientHello (badsum) followed by `tlsrec` of the real one.
    FakeTlsRec,
    /// Fake ClientHello with a low TTL followed by a split of the real one.
    FakeTtlSplit,
    /// Fake ClientHello with a low TTL followed by a disorder split of the
    /// real one.
    FakeTtlDisorder,
    /// Fake ClientHello (badseq) followed by `tlsrec` of the real one.
    FakeBadseqTlsRec,
    /// Fragment the ClientHello packet into IP fragments (IPv4 or IPv6) so a
    /// DPI that does not reassemble IP fragments never sees the SNI. The
    /// server reassembles the fragments into the original TCP segment, so the
    /// TLS handshake stays intact. The parameter is the fragment payload size.
    IpFrag,
    /// Do not modify anything.
    None,
}

/// A concrete strategy with its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strategy {
    pub kind: StrategyKind,
    /// Byte offset inside the TLS record used by split/disorder strategies.
    /// Zero means "automatic": split inside the SNI host name.
    pub position: usize,
    /// TTL used by the [`StrategyKind::Fake`] strategy.
    pub ttl: u8,
}

impl Strategy {
    /// The strategy with default parameters for a kind.
    pub fn new(kind: StrategyKind) -> Self {
        Self {
            kind,
            position: 0,
            // Zero means "use the configured fake_ttl".
            ttl: 0,
        }
    }

    /// Parse a strategy from its textual form: `auto`, `split`, `split2`,
    /// `disorder`, `disorder2`, `fake`, `fake-badsum`, `fake-badseq`,
    /// `fake-noack`, `fake-md5sig`, `fake-ts`, `fake-tlsrec`, `fake-split`,
    /// `fake-disorder`, `fake-md5sig-split`, `fake-md5sig-disorder`,
    /// `fake-badseq-split`, `fake-badseq-disorder`, `tlsrec`, `seqovl`,
    /// `seqovl-disorder`, `multisplit`, `oob`, `none`, optionally with
    /// parameters (`split:64`, `fake:3`). `split2` and `disorder2` split
    /// after two TLS record bytes, as in zapret.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let (name, arg) = match raw.split_once(':') {
            Some((name, arg)) => (name.trim(), Some(arg.trim())),
            None => (raw.trim(), None),
        };
        let lower = name.to_ascii_lowercase();
        let kind = match lower.as_str() {
            "auto" => StrategyKind::Auto,
            "split" | "split2" => StrategyKind::Split,
            "split1" | "split-1" => StrategyKind::Split1,
            "disorder" | "disorder2" => StrategyKind::Disorder,
            "disorder1" | "disorder-1" => StrategyKind::Disorder1,
            "case" | "sni-case" | "snicase" | "mix" | "mixed" => StrategyKind::Case,
            "alias" | "sni-alias" | "replace" | "anon" => StrategyKind::Alias,
            "fake" | "fakedata" => StrategyKind::Fake,
            "fake-badsum" | "fakebadsum" | "badsum" => StrategyKind::FakeBadsum,
            "fake-badseq" | "fakebadseq" | "badseq" => StrategyKind::FakeBadseq,
            "fake-noack" | "fakenoack" | "datanoack" => StrategyKind::FakeDataNoAck,
            "fake-md5sig" | "fakemd5sig" | "md5sig" => StrategyKind::FakeMd5Sig,
            "fake-split" | "fakesplit" | "fake+split" => StrategyKind::FakeSplit,
            "fake-disorder" | "fakedisorder" | "fake+disorder" => StrategyKind::FakeDisorder,
            "fake-md5sig-split" | "md5sig-split" | "fake+md5sig+split" => {
                StrategyKind::FakeMd5SigSplit
            }
            "fake-md5sig-disorder" | "md5sig-disorder" | "fake+md5sig+disorder" => {
                StrategyKind::FakeMd5SigDisorder
            }
            "fake-badseq-split" | "badseq-split" | "fake+badseq+split" => {
                StrategyKind::FakeBadseqSplit
            }
            "fake-badseq-disorder" | "badseq-disorder" | "fake+badseq+disorder" => {
                StrategyKind::FakeBadseqDisorder
            }
            "tlsrec" | "tls-rec" | "tlsrecord" => StrategyKind::TlsRec,
            "seqovl" | "seq-ovl" | "seqovl-split" => StrategyKind::SeqOvl,
            "seqovl-disorder" | "seqovl1" | "seq-ovl-disorder" => StrategyKind::SeqOvlDisorder,
            "multisplit" | "multi-split" | "multisplit2" => StrategyKind::MultiSplit,
            "oob" | "urgent" => StrategyKind::Oob,
            "fake-ts" | "fakets" | "ts" => StrategyKind::FakeTs,
            "fake-ts-split" | "ts-split" | "fake+ts+split" => StrategyKind::FakeTsSplit,
            "fake-ts-disorder" | "ts-disorder" | "fake+ts+disorder" => {
                StrategyKind::FakeTsDisorder
            }
            "fake-tlsrec" | "faketlsrec" | "fake+tlsrec" => StrategyKind::FakeTlsRec,
            "fake-ttl-split" | "ttl-split" | "fake+ttl+split" => StrategyKind::FakeTtlSplit,
            "fake-ttl-disorder" | "ttl-disorder" | "fake+ttl+disorder" => {
                StrategyKind::FakeTtlDisorder
            }
            "fake-badseq-tlsrec" | "badseq-tlsrec" | "fake+badseq+tlsrec" => {
                StrategyKind::FakeBadseqTlsRec
            }
            "ipfrag" | "ip-frag" | "frag" | "ipfragment" => StrategyKind::IpFrag,
            "none" | "off" => StrategyKind::None,
            other => anyhow::bail!("unknown dpi strategy '{other}'"),
        };
        let mut strategy = Self::new(kind);
        if matches!(lower.as_str(), "split2" | "disorder2") {
            strategy.position = 2;
        }
        if let Some(value) = arg {
            let parsed: u32 = value
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid strategy parameter '{value}'"))?;
            match kind {
                StrategyKind::Split
                | StrategyKind::Split1
                | StrategyKind::Disorder
                | StrategyKind::Disorder1
                | StrategyKind::FakeSplit
                | StrategyKind::FakeDisorder
                | StrategyKind::FakeMd5SigSplit
                | StrategyKind::FakeMd5SigDisorder
                | StrategyKind::FakeBadseqSplit
                | StrategyKind::FakeBadseqDisorder
                | StrategyKind::FakeTsSplit
                | StrategyKind::FakeTsDisorder
                | StrategyKind::FakeTtlSplit
                | StrategyKind::FakeTtlDisorder
                | StrategyKind::FakeBadseqTlsRec
                | StrategyKind::TlsRec
                | StrategyKind::SeqOvl
                | StrategyKind::SeqOvlDisorder
                | StrategyKind::IpFrag => strategy.position = parsed as usize,
                StrategyKind::Fake => strategy.ttl = parsed.clamp(1, 255) as u8,
                _ => {}
            }
        }
        Ok(strategy)
    }

    /// Canonical textual form accepted by [`Strategy::parse`], used to store
    /// learned strategies on disk.
    pub fn to_text(self) -> String {
        let name = match self.kind {
            StrategyKind::Auto => "auto",
            StrategyKind::Split => "split",
            StrategyKind::Split1 => "split1",
            StrategyKind::Disorder => "disorder",
            StrategyKind::Disorder1 => "disorder1",
            StrategyKind::Case => "case",
            StrategyKind::Alias => "alias",
            StrategyKind::Fake => "fake",
            StrategyKind::FakeBadsum => "fake-badsum",
            StrategyKind::FakeBadseq => "fake-badseq",
            StrategyKind::FakeDataNoAck => "fake-noack",
            StrategyKind::FakeMd5Sig => "fake-md5sig",
            StrategyKind::FakeSplit => "fake-split",
            StrategyKind::FakeDisorder => "fake-disorder",
            StrategyKind::FakeMd5SigSplit => "fake-md5sig-split",
            StrategyKind::FakeMd5SigDisorder => "fake-md5sig-disorder",
            StrategyKind::FakeBadseqSplit => "fake-badseq-split",
            StrategyKind::FakeBadseqDisorder => "fake-badseq-disorder",
            StrategyKind::TlsRec => "tlsrec",
            StrategyKind::SeqOvl => "seqovl",
            StrategyKind::SeqOvlDisorder => "seqovl-disorder",
            StrategyKind::MultiSplit => "multisplit",
            StrategyKind::Oob => "oob",
            StrategyKind::FakeTs => "fake-ts",
            StrategyKind::FakeTsSplit => "fake-ts-split",
            StrategyKind::FakeTsDisorder => "fake-ts-disorder",
            StrategyKind::FakeTlsRec => "fake-tlsrec",
            StrategyKind::FakeTtlSplit => "fake-ttl-split",
            StrategyKind::FakeTtlDisorder => "fake-ttl-disorder",
            StrategyKind::FakeBadseqTlsRec => "fake-badseq-tlsrec",
            StrategyKind::IpFrag => "ipfrag",
            StrategyKind::None => "none",
        };
        if self.kind == StrategyKind::Fake {
            if self.ttl != 0 {
                return format!("{name}:{}", self.ttl);
            }
            return name.to_string();
        }
        if self.position != 0 {
            format!("{name}:{}", self.position)
        } else {
            name.to_string()
        }
    }

    /// Split position actually used by the fake+split strategies: an explicit
    /// position, or the default 2 (after the TLS record header, like zapret's
    /// `fake,split2`). Shown in the log so two strategies of the same kind are
    /// distinguishable.
    fn effective_split_position(self) -> usize {
        if self.position == 0 {
            2
        } else {
            self.position
        }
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
            StrategyKind::Split1 => {
                "Разделение ClientHello после первого байта".to_string()
            }
            StrategyKind::Disorder => {
                "Обратный порядок сегментов ClientHello (disorder)".to_string()
            }
            StrategyKind::Disorder1 => {
                "Обратный порядок сегментов после первого байта (disorder1)".to_string()
            }
            StrategyKind::Case => {
                "Смена регистра SNI (несовместимо с TLS 1.3)".to_string()
            }
            StrategyKind::Alias => {
                "Подмена SNI (несовместимо с TLS 1.3)".to_string()
            }
            StrategyKind::Fake if self.ttl == 0 => {
                "Фейковый ClientHello с TTL из настроек".to_string()
            }
            StrategyKind::Fake => {
                format!("Фейковый ClientHello с TTL={}", self.ttl)
            }
            StrategyKind::FakeBadsum => {
                "Фейковый ClientHello с неверной контрольной суммой".to_string()
            }
            StrategyKind::FakeBadseq => {
                "Фейковый ClientHello со сдвинутым sequence number".to_string()
            }
            StrategyKind::FakeDataNoAck => {
                "Фейковый ClientHello без флага ACK".to_string()
            }
            StrategyKind::FakeMd5Sig => {
                "Фейковый ClientHello с опцией TCP MD5 (md5sig)".to_string()
            }
            StrategyKind::FakeSplit if self.position == 0 => {
                "Фейковый ClientHello + разделение настоящего внутри SNI".to_string()
            }
            StrategyKind::FakeSplit => {
                format!(
                    "Фейковый ClientHello + разделение настоящего (позиция {})",
                    self.position
                )
            }
            StrategyKind::FakeDisorder if self.position == 0 => {
                "Фейковый ClientHello + обратный порядок сегментов".to_string()
            }
            StrategyKind::FakeDisorder => {
                format!(
                    "Фейковый ClientHello + обратный порядок сегментов (позиция {})",
                    self.position
                )
            }
            StrategyKind::FakeMd5SigSplit => {
                format!(
                    "Фейковый ClientHello (md5sig) + разделение настоящего (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeMd5SigDisorder => {
                format!(
                    "Фейковый ClientHello (md5sig) + обратный порядок сегментов (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeBadseqSplit => {
                format!(
                    "Фейковый ClientHello (badseq) + разделение настоящего (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeBadseqDisorder => {
                format!(
                    "Фейковый ClientHello (badseq) + обратный порядок сегментов (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::TlsRec if self.position == 0 => {
                "Разбиение ClientHello на две TLS-записи (tlsrec)".to_string()
            }
            StrategyKind::TlsRec => {
                format!("Разбиение ClientHello на две TLS-записи (позиция {})", self.position)
            }
            StrategyKind::SeqOvl => {
                "Разделение ClientHello с перекрытием сегментов (seqovl)".to_string()
            }
            StrategyKind::SeqOvlDisorder => {
                "Перекрытие сегментов ClientHello в обратном порядке (seqovl-disorder)"
                    .to_string()
            }
            StrategyKind::MultiSplit => {
                "Разделение ClientHello на множество сегментов (multisplit)".to_string()
            }
            StrategyKind::Oob => {
                "Вынос первого байта ClientHello в срочный сегмент (oob)".to_string()
            }
            StrategyKind::FakeTs => {
                "Фейковый ClientHello с устаревшей опцией TCP timestamp (ts)".to_string()
            }
            StrategyKind::FakeTsSplit => {
                format!(
                    "Фейковый ClientHello (ts) + разделение настоящего (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeTsDisorder => {
                format!(
                    "Фейковый ClientHello (ts) + обратный порядок сегментов (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeTlsRec => {
                "Фейковый ClientHello + две TLS-записи настоящего".to_string()
            }
            StrategyKind::FakeTtlSplit => {
                format!(
                    "Фейковый ClientHello с низким TTL + разделение настоящего (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeTtlDisorder => {
                format!(
                    "Фейковый ClientHello с низким TTL + обратный порядок сегментов (позиция {})",
                    self.effective_split_position()
                )
            }
            StrategyKind::FakeBadseqTlsRec => {
                "Фейковый ClientHello (badseq) + две TLS-записи настоящего".to_string()
            }
            StrategyKind::IpFrag if self.position == 0 => {
                "Фрагментация IP-пакета ClientHello".to_string()
            }
            StrategyKind::IpFrag => {
                format!(
                    "Фрагментация IP-пакета ClientHello (размер фрагмента {})",
                    self.position
                )
            }
            StrategyKind::None => "Без модификации пакетов".to_string(),
        }
    }

    /// Whether this strategy modifies TLS ClientHello packets at all.
    #[allow(dead_code)]
    pub fn is_active(self) -> bool {
        !matches!(self.kind, StrategyKind::None)
    }

    /// Concrete strategies tried by the legacy global auto selector, in order.
    /// Kept as a reference list for manual configuration and tests; the
    /// per-host selector now builds service profiles (see engine.rs).
    #[allow(dead_code)]
    pub fn auto_order() -> Vec<Strategy> {
        vec![
            Strategy {
                kind: StrategyKind::FakeBadseqSplit,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::FakeBadseqDisorder,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::TlsRec,
                position: 1,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::TlsRec,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::SeqOvl,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::SeqOvlDisorder,
                position: 2,
                ttl: 0,
            },
            Strategy::new(StrategyKind::MultiSplit),
            Strategy::new(StrategyKind::Oob),
            Strategy {
                kind: StrategyKind::FakeTsSplit,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::FakeTsDisorder,
                position: 2,
                ttl: 0,
            },
            Strategy::new(StrategyKind::FakeTs),
            Strategy::new(StrategyKind::FakeTlsRec),
            Strategy::new(StrategyKind::FakeBadseq),
            Strategy::new(StrategyKind::FakeBadsum),
            Strategy::new(StrategyKind::FakeMd5Sig),
            Strategy {
                kind: StrategyKind::FakeSplit,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::FakeDisorder,
                position: 2,
                ttl: 0,
            },
            Strategy::new(StrategyKind::FakeMd5SigSplit),
            Strategy::new(StrategyKind::FakeMd5SigDisorder),
            Strategy {
                kind: StrategyKind::Disorder,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::Split,
                position: 2,
                ttl: 0,
            },
            Strategy::new(StrategyKind::Disorder1),
            Strategy::new(StrategyKind::Split1),
            Strategy::new(StrategyKind::Disorder),
            Strategy::new(StrategyKind::FakeDataNoAck),
            Strategy {
                kind: StrategyKind::Fake,
                position: 0,
                ttl: 5,
            },
            Strategy {
                kind: StrategyKind::Fake,
                position: 0,
                ttl: 8,
            },
            Strategy::new(StrategyKind::FakeSplit),
            Strategy::new(StrategyKind::FakeDisorder),
            Strategy::new(StrategyKind::Split),
            Strategy {
                kind: StrategyKind::IpFrag,
                position: 24,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::IpFrag,
                position: 16,
                ttl: 0,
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
        assert_eq!(Strategy::parse("split1").unwrap().kind, StrategyKind::Split1);
        assert_eq!(Strategy::parse("disorder").unwrap().kind, StrategyKind::Disorder);
        assert_eq!(Strategy::parse("disorder1").unwrap().kind, StrategyKind::Disorder1);
        assert_eq!(Strategy::parse("case").unwrap().kind, StrategyKind::Case);
        assert_eq!(Strategy::parse("alias").unwrap().kind, StrategyKind::Alias);
        assert_eq!(Strategy::parse("fake").unwrap().kind, StrategyKind::Fake);
        assert_eq!(Strategy::parse("fake-badsum").unwrap().kind, StrategyKind::FakeBadsum);
        assert_eq!(Strategy::parse("badseq").unwrap().kind, StrategyKind::FakeBadseq);
        assert_eq!(Strategy::parse("datanoack").unwrap().kind, StrategyKind::FakeDataNoAck);
        assert_eq!(Strategy::parse("md5sig").unwrap().kind, StrategyKind::FakeMd5Sig);
        assert_eq!(Strategy::parse("fake-split").unwrap().kind, StrategyKind::FakeSplit);
        assert_eq!(Strategy::parse("fake+disorder").unwrap().kind, StrategyKind::FakeDisorder);
        assert_eq!(
            Strategy::parse("fake-md5sig-split").unwrap().kind,
            StrategyKind::FakeMd5SigSplit
        );
        assert_eq!(
            Strategy::parse("fake-md5sig-disorder").unwrap().kind,
            StrategyKind::FakeMd5SigDisorder
        );
        assert_eq!(
            Strategy::parse("fake-badseq-split").unwrap().kind,
            StrategyKind::FakeBadseqSplit
        );
        assert_eq!(
            Strategy::parse("badseq-disorder").unwrap().kind,
            StrategyKind::FakeBadseqDisorder
        );
        assert_eq!(Strategy::parse("tlsrec").unwrap().kind, StrategyKind::TlsRec);
        assert_eq!(Strategy::parse("tlsrec:2").unwrap().position, 2);
        assert_eq!(Strategy::parse("seqovl").unwrap().kind, StrategyKind::SeqOvl);
        assert_eq!(
            Strategy::parse("seqovl-disorder").unwrap().kind,
            StrategyKind::SeqOvlDisorder
        );
        assert_eq!(Strategy::parse("multisplit").unwrap().kind, StrategyKind::MultiSplit);
        assert_eq!(Strategy::parse("oob").unwrap().kind, StrategyKind::Oob);
        assert_eq!(Strategy::parse("fake-ts").unwrap().kind, StrategyKind::FakeTs);
        assert_eq!(Strategy::parse("fake-ts-split").unwrap().kind, StrategyKind::FakeTsSplit);
        assert_eq!(
            Strategy::parse("fake-ts-disorder").unwrap().kind,
            StrategyKind::FakeTsDisorder
        );
        assert_eq!(
            Strategy::parse("fake-tlsrec").unwrap().kind,
            StrategyKind::FakeTlsRec
        );
        assert_eq!(Strategy::parse("ipfrag").unwrap().kind, StrategyKind::IpFrag);
        assert_eq!(Strategy::parse("ipfrag:24").unwrap().position, 24);
        assert_eq!(
            Strategy::parse("fake-ttl-split").unwrap().kind,
            StrategyKind::FakeTtlSplit
        );
        assert_eq!(
            Strategy::parse("fake-ttl-disorder").unwrap().kind,
            StrategyKind::FakeTtlDisorder
        );
        assert_eq!(
            Strategy::parse("fake-badseq-tlsrec").unwrap().kind,
            StrategyKind::FakeBadseqTlsRec
        );
        assert_eq!(Strategy::parse("none").unwrap().kind, StrategyKind::None);
    }

    #[test]
    fn split2_and_disorder2_use_position_two() {
        let split = Strategy::parse("split2").unwrap();
        assert_eq!(split.kind, StrategyKind::Split);
        assert_eq!(split.position, 2);
        let disorder = Strategy::parse("disorder2").unwrap();
        assert_eq!(disorder.kind, StrategyKind::Disorder);
        assert_eq!(disorder.position, 2);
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

        let disorder = Strategy::parse("disorder:12").unwrap();
        assert_eq!(disorder.kind, StrategyKind::Disorder);
        assert_eq!(disorder.position, 12);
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
        // Changing the ClientHello breaks TLS 1.3 CertificateVerify, so the
        // automatic selector must not use case/alias.
        assert!(order
            .iter()
            .all(|strategy| !matches!(strategy.kind, StrategyKind::Case | StrategyKind::Alias)));
    }

    #[test]
    fn to_text_round_trips_through_parse() {
        for strategy in Strategy::auto_order() {
            let parsed = Strategy::parse(&strategy.to_text()).expect("round trip");
            assert_eq!(parsed, strategy, "text: {}", strategy.to_text());
        }
        assert_eq!(Strategy::parse("fake:5").unwrap().to_text(), "fake:5");
        assert_eq!(Strategy::parse("split2").unwrap().to_text(), "split:2");
        assert_eq!(Strategy::parse("none").unwrap().to_text(), "none");
    }

    #[test]
    fn none_is_inactive() {
        assert!(!Strategy::new(StrategyKind::None).is_active());
        assert!(Strategy::new(StrategyKind::Split).is_active());
    }

    #[test]
    fn describe_distinguishes_split_positions() {
        // Two fake+split strategies with different split positions must not
        // produce the same log text: the log showed "switching to" the same
        // strategy when only the position changed.
        let first = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 1,
            ttl: 0,
        };
        let second = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 2,
            ttl: 0,
        };
        assert_ne!(first.describe(), second.describe());
        assert!(first.describe().contains("позиция 1"));
        assert!(second.describe().contains("позиция 2"));
        // Position 0 means zapret's default split2.
        let default = Strategy::new(StrategyKind::FakeBadseqSplit);
        assert!(default.describe().contains("позиция 2"));
        assert_ne!(
            Strategy::new(StrategyKind::FakeTsSplit).describe(),
            Strategy::new(StrategyKind::FakeTsDisorder).describe()
        );
        assert_ne!(
            Strategy::new(StrategyKind::FakeSplit).describe(),
            Strategy::new(StrategyKind::FakeDisorder).describe()
        );
    }
}
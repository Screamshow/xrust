//! Memory-Mapped Rule-Sets (TSRS) and Incremental Delta Updates (TDLT).
//!
//! Matches against memory-mapped rule tables and applies incremental diffs
//! without re-downloading the source rules.

pub mod compiler;
pub mod delta;
pub mod format;
pub mod matcher;
pub mod mmap_io;

pub use compiler::{RuleSetCompiler, tsrs_unsupported};
pub use delta::{DeltaBuilder, apply_delta};

use self::matcher::MmapView;
use self::mmap_io::MmapBuffer;
use crate::route::ConnContext;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MmapMode {
    #[default]
    Auto,
    Mmap,
    Memory,
}

impl MmapMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "mmap" => Some(Self::Mmap),
            "memory" | "ram" => Some(Self::Memory),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn should_use_mmap(self) -> bool {
        matches!(self, Self::Mmap)
    }
}

pub struct MmapRuleSet {
    buffer: MmapBuffer,
    path: Option<PathBuf>,
    port_max_ends: Box<[u16]>,
}

impl std::fmt::Debug for MmapRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapRuleSet")
            .field("path", &self.path)
            .field("len", &self.buffer.len())
            .finish()
    }
}

impl MmapRuleSet {
    /// Open an existing .tsrs file from disk/tmpfs.
    pub fn open<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        Self::open_with_mode(path, MmapMode::Auto)
    }

    /// Open an existing .tsrs file with the specified MmapMode.
    pub fn open_with_mode<P: AsRef<Path>>(path: P, mode: MmapMode) -> std::io::Result<Self> {
        Self::from_file(std::fs::File::open(&path)?, path.as_ref(), mode)
    }

    pub(super) fn from_file(
        mut file: std::fs::File,
        path: &Path,
        mode: MmapMode,
    ) -> std::io::Result<Self> {
        use std::io::Read;
        let buffer = if mode == MmapMode::Memory {
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            MmapBuffer::from_bytes(&data)
        } else {
            MmapBuffer::from_file(file)?
        };
        let view = MmapView::parse(&buffer).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid TSRS binary rule-set header",
            )
        })?;
        let port_max_ends = view.build_port_max_ends();
        Ok(Self {
            buffer,
            path: Some(path.to_owned()),
            port_max_ends,
        })
    }

    /// Construct directly from in-memory compiled bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        // validate the page-aligned copy: the caller's slice may sit at any
        // address, and `view` parses the copy anyway
        let buffer = MmapBuffer::from_bytes(bytes);
        let port_max_ends = MmapView::parse(&buffer)?.build_port_max_ends();
        Some(Self {
            buffer,
            path: None,
            port_max_ends,
        })
    }

    /// View into the parsed tables.
    #[inline]
    pub fn view(&self) -> MmapView<'_> {
        let mut view = MmapView::parse(&self.buffer).expect("already validated during creation");
        view.port_max_ends = Some(&self.port_max_ends);
        view
    }

    #[inline]
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.view().matches(ctx)
    }

    #[inline]
    pub fn rule_count(&self) -> usize {
        self.view().rule_count()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.buffer
    }
}

#[cfg(test)]
mod tests {
    use super::compiler::RuleSetCompiler;
    use super::delta::{DeltaBuilder, apply_delta, sha256_digest};
    use super::*;
    use serde_json::json;

    #[test]
    fn test_tsrs_compile_and_mmap_match() {
        let mut compiler = RuleSetCompiler::new();
        let rules = vec![json!({
            "domain": ["example.com", "openai.com"],
            "domain_suffix": [".google.com", "cloudflare.com"],
            "domain_keyword": ["torrent"],
            "ip_cidr": ["192.168.1.0/24", "10.0.0.1/32"],
            "port": [80, 443],
            "port_range": ["8000-8080"]
        })];
        compiler.feed_rules(&rules);
        let bytes = compiler.finish();

        let set = MmapRuleSet::from_bytes(&bytes).expect("parse TSRS");
        assert_eq!(set.rule_count(), 1);

        let view = set.view();

        // 1. Exact domain
        assert!(view.matches_domain("example.com"));
        assert!(view.matches_domain("openai.com"));
        assert!(!view.matches_domain("other.com"));

        // 2. Suffix
        assert!(view.matches_domain("www.google.com"));
        assert!(view.matches_domain("mail.google.com"));
        assert!(!view.matches_domain("google.com"));
        assert!(view.matches_domain("sub.cloudflare.com"));
        assert!(view.matches_domain("cloudflare.com"));
        assert!(!view.matches_domain("notgoogle.com"));

        // 3. Keyword
        assert!(view.matches_domain("mytorrentsite.org"));
        assert!(!view.matches_domain("cleansite.org"));

        // 4. IPv4
        assert!(view.matches_ip("192.168.1.50".parse().unwrap()));
        assert!(view.matches_ip("10.0.0.1".parse().unwrap()));
        assert!(!view.matches_ip("10.0.0.2".parse().unwrap()));
        assert!(!view.matches_ip("192.168.2.1".parse().unwrap()));

        // 5. Ports
        assert!(view.matches_port(80));
        assert!(view.matches_port(443));
        assert!(view.matches_port(8000));
        assert!(view.matches_port(8050));
        assert!(view.matches_port(8080));
        assert!(!view.matches_port(8081));
    }

    #[test]
    fn test_tsrs_incremental_delta_patch() {
        let mut compiler1 = RuleSetCompiler::new();
        compiler1.add_domain("alpha.com");
        compiler1.add_suffix(".beta.com"); // historical inputs lost the dot
        compiler1.add_cidr("1.1.1.0/24");
        compiler1.add_port_range(100, 200);
        compiler1.add_port_range(120, 130);
        let base_bytes = compiler1.finish();
        let base_hash = sha256_digest(&base_bytes);

        // Build target in one shot
        let mut compiler2 = RuleSetCompiler::new();
        compiler2.add_domain("gamma.com"); // added
        compiler2.add_suffix("beta.com"); // kept
        compiler2.add_suffix("delta.example");
        compiler2.add_cidr("1.1.1.0/24"); // kept
        compiler2.add_cidr("8.8.8.8/32"); // added
        compiler2.add_port_range(100, 200); // the nested range is removed
        let target_bytes = compiler2.finish();
        let target_hash = sha256_digest(&target_bytes);

        // Build delta: del alpha.com, add gamma.com, add 8.8.8.8/32
        let mut delta_builder = DeltaBuilder::new(base_hash, target_hash);
        delta_builder.del_domain("alpha.com");
        delta_builder.add_domain("gamma.com");
        delta_builder.add_cidr("8.8.8.8/32");
        delta_builder.add_suffix(".delta.example");
        let mut delta_bytes = delta_builder.finish();
        delta_bytes.push(super::delta::OP_DEL_PORT);
        delta_bytes.extend_from_slice(&120u16.to_le_bytes());
        delta_bytes.extend_from_slice(&130u16.to_le_bytes());

        // Apply delta
        let patched_bytes = apply_delta(&base_bytes, &delta_bytes).expect("apply delta");
        assert_eq!(sha256_digest(&patched_bytes), target_hash);

        let patched_set = MmapRuleSet::from_bytes(&patched_bytes).expect("parse patched TSRS");
        let view = patched_set.view();

        assert!(
            !view.matches_domain("alpha.com"),
            "alpha.com should be deleted"
        );
        assert!(
            view.matches_domain("gamma.com"),
            "gamma.com should be added"
        );
        assert!(
            view.matches_domain("sub.beta.com"),
            "beta.com should be kept"
        );
        assert!(view.matches_domain("beta.com"));
        assert!(view.matches_domain("delta.example"));
        assert!(view.matches_port(150));
        assert!(
            view.matches_ip("8.8.8.8".parse().unwrap()),
            "8.8.8.8 should be added"
        );
    }

    #[test]
    fn legacy_ranges_are_matched_without_rewriting_the_image() {
        let mut compiler = RuleSetCompiler::new();
        compiler.add_port_range(100, 200);
        compiler.add_port_range(120, 130);
        compiler.add_port_range(210, 220);
        let bytes = compiler.finish();
        let set = MmapRuleSet::from_bytes(&bytes).unwrap();
        assert_eq!(set.raw_bytes(), bytes.as_slice());
        assert_eq!(set.view().dest_ports.len(), 3);

        for view in [MmapView::parse(set.raw_bytes()).unwrap(), set.view()] {
            for (port, expected) in [
                (99, false),
                (130, true),
                (200, true),
                (201, false),
                (210, true),
            ] {
                assert_eq!(view.matches_port(port), expected, "port {port}");
            }
        }
    }

    #[test]
    fn delta_preserves_literal_strings_in_the_base() {
        let base = RuleSetCompiler::new()
            .compile(&[json!({"domain_suffix": [".example.com"], "domain": ["UPPER.com"]})])
            .unwrap();
        let target = RuleSetCompiler::new()
            .compile(&[json!({
                "domain_suffix": [".example.com"],
                "domain": ["UPPER.com", "new.com"]
            })])
            .unwrap();
        let mut delta = DeltaBuilder::new(sha256_digest(&base), sha256_digest(&target));
        delta.add_domain("new.com");
        let patched = apply_delta(&base, &delta.finish()).unwrap();
        assert_eq!(patched, target);

        let set = MmapRuleSet::from_bytes(&patched).unwrap();
        let view = set.view();
        assert!(view.matches_domain("new.com"));
        assert!(view.matches_domain("sub.example.com"));
        assert!(!view.matches_domain("example.com"));
        assert!(!view.matches_domain("upper.com"));
    }

    /// CQ-04: every table starts on its entry type's alignment. An
    /// `Ipv6Entry` (u128) table on 8 bytes made every IPv6 match UB.
    #[test]
    fn tsrs_tables_are_aligned_for_their_entries() {
        let mut compiler = RuleSetCompiler::new();
        compiler.add_domain("a.example");
        compiler.add_cidr("10.0.0.0/8");
        compiler.add_cidr("2001:db8::/32");
        compiler.add_port_range(80, 80);
        let bytes = compiler.finish();
        let header = super::format::Header::parse(&bytes).expect("header");
        for (name, offset) in [
            ("domains", header.domains_offset),
            ("suffixes", header.suffixes_offset),
            ("keywords", header.keywords_offset),
            ("dest_v4", header.dest_v4_offset),
            ("dest_v6", header.dest_v6_offset),
            ("dest_ports", header.dest_ports_offset),
        ] {
            assert_eq!(offset % 16, 0, "{name} table at {offset}");
        }
        let set = MmapRuleSet::from_bytes(&bytes).expect("parse TSRS");
        assert!(set.view().matches_ip("2001:db8::1".parse().unwrap()));
        assert!(!set.view().matches_ip("2001:db9::1".parse().unwrap()));
        assert!(set.view().matches_ip("10.1.2.3".parse().unwrap()));
    }

    /// CQ-04: a corrupt prefix length is skipped, not shifted out of range.
    #[test]
    fn tsrs_out_of_range_prefix_is_ignored() {
        let mut compiler = RuleSetCompiler::new();
        compiler.add_cidr("10.0.0.0/8");
        let mut bytes = compiler.finish();
        let header = super::format::Header::parse(&bytes).expect("header");
        // `prefix_len` follows the 4-byte address
        bytes[header.dest_v4_offset as usize + 4] = 40;
        let set = MmapRuleSet::from_bytes(&bytes).expect("parse TSRS");
        assert!(!set.view().matches_ip("10.1.2.3".parse().unwrap()));
        assert!(!set.view().matches_ip("192.0.2.1".parse().unwrap()));
    }
}

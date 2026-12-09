//! Zero-copy matcher running directly over memory-mapped TSRS buffers.

use super::format::*;
use crate::route::ConnContext;
use crate::route::rule::domain_hosts;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug)]
pub struct MmapView<'a> {
    pub(crate) header: &'a Header,
    pub(crate) domains: &'a [DomainEntry],
    pub(crate) suffixes: &'a [DomainEntry],
    pub(crate) keywords: &'a [DomainEntry],
    pub(crate) dest_v4: &'a [Ipv4Entry],
    pub(crate) dest_v6: &'a [Ipv6Entry],
    pub(crate) dest_ports: &'a [PortRangeEntry],
    pub(crate) string_table: &'a [u8],
    // None for a raw view. MmapRuleSet supplies an empty slice for already
    // monotone ends, or the prefix maxima for overlapping legacy ranges.
    pub(super) port_max_ends: Option<&'a [u16]>,
}

impl<'a> MmapView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let header = Header::parse(bytes)?;

        // Safety: all entries are Plain Old Data (repr(C)); every table is
        // checked against the buffer length and its type's alignment before
        // a typed slice is formed (`slice_at`). The offsets come from the
        // file, which may be corrupt or hostile.
        if !(bytes.as_ptr() as *const Header).is_aligned() {
            return None;
        }
        let string_start = header.string_table_offset as usize;
        let string_end = string_start.checked_add(header.string_table_len as usize)?;
        let string_table = bytes.get(string_start..string_end)?;

        let domains = Self::slice_at::<DomainEntry>(
            bytes,
            header.domains_offset as usize,
            header.domains_count as usize,
        )?;

        let suffixes = Self::slice_at::<DomainEntry>(
            bytes,
            header.suffixes_offset as usize,
            header.suffixes_count as usize,
        )?;

        let keywords = Self::slice_at::<DomainEntry>(
            bytes,
            header.keywords_offset as usize,
            header.keywords_count as usize,
        )?;

        let dest_v4 = Self::slice_at::<Ipv4Entry>(
            bytes,
            header.dest_v4_offset as usize,
            header.dest_v4_count as usize,
        )?;

        let dest_v6 = Self::slice_at::<Ipv6Entry>(
            bytes,
            header.dest_v6_offset as usize,
            header.dest_v6_count as usize,
        )?;

        let dest_ports = Self::slice_at::<PortRangeEntry>(
            bytes,
            header.dest_ports_offset as usize,
            header.dest_ports_count as usize,
        )?;

        // Length checked by `Header::parse`, alignment above.
        let header_ref = unsafe { &*(bytes.as_ptr() as *const Header) };

        Some(Self {
            header: header_ref,
            domains,
            suffixes,
            keywords,
            dest_v4,
            dest_v6,
            dest_ports,
            string_table,
            port_max_ends: None,
        })
    }

    fn slice_at<T>(bytes: &'a [u8], offset: usize, count: usize) -> Option<&'a [T]> {
        if count == 0 {
            return Some(&[]);
        }
        // checked: on 32-bit targets `count * size` wraps for a hostile count
        let byte_len = count.checked_mul(std::mem::size_of::<T>())?;
        let end = offset.checked_add(byte_len)?;
        let table = bytes.get(offset..end)?;
        // `u128` in `Ipv6Entry` needs 16 on 64-bit targets; a misaligned
        // `&[T]` is undefined behaviour even where the CPU tolerates it
        let ptr = table.as_ptr() as *const T;
        if !ptr.is_aligned() {
            return None;
        }
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
    }

    pub fn rule_count(&self) -> usize {
        self.header.total_rules as usize
    }

    /// Match a live connection context against the stored tables.
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        // 1. Match destination domain
        for host in domain_hosts(ctx) {
            #[allow(clippy::collapsible_if)]
            if self.matches_normalized_domain(&host) {
                return true;
            }
        }

        // 2. Match destination IP CIDR
        if let crate::inbound::Target::Ip(addr) = &ctx.destination {
            #[allow(clippy::collapsible_if)]
            if self.matches_ip(addr.ip()) {
                return true;
            }
        }

        // 3. Match destination Port
        self.matches_port(ctx.destination.port())
    }

    /// Match exact domain, suffix, or keyword.
    pub fn matches_domain(&self, domain: &str) -> bool {
        if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            self.matches_normalized_domain(&domain.to_ascii_lowercase())
        } else {
            self.matches_normalized_domain(domain)
        }
    }

    fn matches_normalized_domain(&self, domain: &str) -> bool {
        let contains = |table: &[DomainEntry], name: &str| {
            table
                .binary_search_by(|entry| entry.as_str(self.string_table).unwrap_or("").cmp(name))
                .is_ok()
        };
        if contains(self.domains, domain) {
            return true;
        }

        if !self.suffixes.is_empty() {
            // Plain table entries match the apex and label parents.
            if contains(self.suffixes, domain)
                || domain
                    .match_indices('.')
                    .any(|(at, _)| contains(self.suffixes, &domain[at + 1..]))
            {
                return true;
            }
            // Only search literal dot boundaries if the table has any. The
            // first suffix in most historical tables already sorts past '.'.
            let first = self.suffixes[0].as_str(self.string_table).unwrap_or("");
            let dotted_at = if first < "." {
                self.suffixes
                    .partition_point(|entry| entry.as_str(self.string_table).unwrap_or("") < ".")
            } else {
                0
            };
            if self
                .suffixes
                .get(dotted_at)
                .and_then(|entry| entry.as_str(self.string_table))
                .is_some_and(|suffix| suffix.starts_with('.'))
                && domain
                    .match_indices('.')
                    .any(|(at, _)| contains(&self.suffixes[dotted_at..], &domain[at..]))
            {
                return true;
            }
        }

        self.keywords
            .iter()
            .filter_map(|entry| entry.as_str(self.string_table))
            .any(|keyword| domain.contains(keyword))
    }

    /// Match IP against IPv4 and IPv6 CIDR tables.
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                // a prefix over 32 only comes from a corrupt file: skip it
                // rather than shift out of range
                for entry in self.dest_v4.iter().filter(|e| e.prefix_len <= 32) {
                    let mask = if entry.prefix_len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - entry.prefix_len)
                    };
                    if (target & mask) == entry.addr {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                for entry in self.dest_v6.iter().filter(|e| e.prefix_len <= 128) {
                    let mask = if entry.prefix_len == 0 {
                        0
                    } else {
                        u128::MAX << (128 - entry.prefix_len)
                    };
                    if (target & mask) == entry.addr {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Match destination port against sorted port ranges.
    pub fn matches_port(&self, port: u16) -> bool {
        let idx = self.dest_ports.partition_point(|range| range.start <= port);
        let Some(last) = idx.checked_sub(1) else {
            return false;
        };
        match self.port_max_ends {
            Some(ends) => port <= ends.get(last).copied().unwrap_or(self.dest_ports[last].end),
            None => self.dest_ports[..idx]
                .iter()
                .rev()
                .any(|range| port <= range.end),
        }
    }

    /// Keep a lookup aid only for tables whose range ends decrease.
    pub(super) fn build_port_max_ends(&self) -> Box<[u16]> {
        if self
            .dest_ports
            .windows(2)
            .all(|pair| pair[0].end <= pair[1].end)
        {
            return Box::default();
        }
        self.dest_ports
            .iter()
            .scan(0, |max_end, range| {
                *max_end = (*max_end).max(range.end);
                Some(*max_end)
            })
            .collect()
    }
}

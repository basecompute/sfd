//! Address classification.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The class an allow rule approves. A rule matches only destinations whose every resolved
/// address is of exactly this class.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum AddressClass {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// `169.254.0.0/16`, `fe80::/10` (cloud metadata addresses are forbidden, not link-local).
    LinkLocal,
    /// RFC 1918, shared address space `100.64.0.0/10`, unique-local `fc00::/7`, site-local
    /// `fec0::/10`.
    Private,
    /// Globally routable unicast.
    Public,
}

impl AddressClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::Private => "private",
            Self::Public => "public",
        }
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Addresses no allow rule can approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForbiddenKind {
    CloudMetadata,
    Unspecified,
    Multicast,
    Broadcast,
    Reserved,
    Ipv4Embedding,
}

impl ForbiddenKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudMetadata => "a cloud metadata endpoint",
            Self::Unspecified => "an unspecified address",
            Self::Multicast => "a multicast address",
            Self::Broadcast => "a broadcast address",
            Self::Reserved => "a reserved or non-routable address",
            Self::Ipv4Embedding => {
                "an IPv6 address carrying an IPv4 address through a translator or tunnel"
            }
        }
    }
}

impl fmt::Display for ForbiddenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

type Class = Result<AddressClass, ForbiddenKind>;

const V4: &[([u8; 4], u8, Class)] = {
    use AddressClass::*;
    use ForbiddenKind::*;
    &[
        ([169, 254, 169, 0], 24, Err(CloudMetadata)),
        ([169, 254, 170, 0], 24, Err(CloudMetadata)),
        ([100, 100, 100, 200], 32, Err(CloudMetadata)),
        ([168, 63, 129, 16], 32, Err(CloudMetadata)),
        ([0, 0, 0, 0], 8, Err(Unspecified)),
        ([127, 0, 0, 0], 8, Ok(Loopback)),
        ([169, 254, 0, 0], 16, Ok(LinkLocal)),
        ([10, 0, 0, 0], 8, Ok(Private)),
        ([172, 16, 0, 0], 12, Ok(Private)),
        ([192, 168, 0, 0], 16, Ok(Private)),
        ([100, 64, 0, 0], 10, Ok(Private)),
        ([192, 0, 0, 0], 24, Err(Reserved)),
        ([192, 0, 2, 0], 24, Err(Reserved)),
        ([198, 51, 100, 0], 24, Err(Reserved)),
        ([203, 0, 113, 0], 24, Err(Reserved)),
        ([198, 18, 0, 0], 15, Err(Reserved)),
        ([192, 88, 99, 0], 24, Err(Reserved)),
        ([255, 255, 255, 255], 32, Err(Broadcast)),
        ([224, 0, 0, 0], 4, Err(Multicast)),
        ([240, 0, 0, 0], 4, Err(Reserved)),
    ]
};

const V6: &[([u16; 8], u8, Class)] = {
    use AddressClass::*;
    use ForbiddenKind::*;
    &[
        ([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0], 32, Err(CloudMetadata)),
        (
            [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254],
            128,
            Err(CloudMetadata),
        ),
        (
            [0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe],
            128,
            Err(CloudMetadata),
        ),
        (
            [0xfe80, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe],
            128,
            Err(CloudMetadata),
        ),
        ([0, 0, 0, 0, 0, 0, 0, 0], 128, Err(Unspecified)),
        ([0, 0, 0, 0, 0, 0, 0, 1], 128, Ok(Loopback)),
        ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96, Err(Ipv4Embedding)),
        ([0, 0, 0, 0, 0, 0, 0, 0], 96, Err(Ipv4Embedding)),
        ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96, Err(Ipv4Embedding)),
        ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48, Err(Ipv4Embedding)),
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, Err(Ipv4Embedding)),
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32, Err(Ipv4Embedding)),
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64, Err(Reserved)),
        ([0x2001, 0x2, 0, 0, 0, 0, 0, 0], 48, Err(Reserved)),
        ([0x2001, 0x10, 0, 0, 0, 0, 0, 0], 28, Err(Reserved)),
        ([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28, Err(Reserved)),
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32, Err(Reserved)),
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, Err(Reserved)),
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, Ok(LinkLocal)),
        ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10, Ok(Private)),
        ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, Ok(Private)),
        ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, Err(Multicast)),
        ([0x2000, 0, 0, 0, 0, 0, 0, 0], 3, Ok(Public)),
    ]
};

fn v6(a: [u16; 8]) -> Ipv6Addr {
    Ipv6Addr::new(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7])
}

/// The address actually reached: an IPv4-mapped IPv6 address is the IPv4 address.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// Classifies an address.
pub fn classify(ip: IpAddr) -> Result<AddressClass, ForbiddenKind> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    for (net, prefix, class) in V4 {
        if in_v4(ip, *net, *prefix) {
            return *class;
        }
    }
    Ok(AddressClass::Public)
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

fn classify_v6(ip: Ipv6Addr) -> Class {
    let bits = u128::from(ip);
    // NAT64 well-known prefix: public only when it translates to a public IPv4 address.
    if in_v6(ip, Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96) {
        return match classify_v4(Ipv4Addr::from((bits & 0xffff_ffff) as u32)) {
            Ok(AddressClass::Public) => Ok(AddressClass::Public),
            Err(ForbiddenKind::CloudMetadata) => Err(ForbiddenKind::CloudMetadata),
            _ => Err(ForbiddenKind::Ipv4Embedding),
        };
    }
    let embedded = if in_v6(ip, Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16) {
        Some(Ipv4Addr::from(((bits >> 80) & 0xffff_ffff) as u32))
    } else if in_v6(ip, Ipv6Addr::UNSPECIFIED, 96) && bits > 1 {
        Some(Ipv4Addr::from((bits & 0xffff_ffff) as u32))
    } else {
        None
    };
    if let Some(v4) = embedded {
        return match classify_v4(v4) {
            Err(ForbiddenKind::CloudMetadata) => Err(ForbiddenKind::CloudMetadata),
            _ => Err(ForbiddenKind::Ipv4Embedding),
        };
    }
    for (net, prefix, class) in V6 {
        if in_v6(ip, v6(*net), *prefix) {
            return *class;
        }
    }
    Err(ForbiddenKind::Reserved)
}

/// A conflict between an allow-rule address range and the classification table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RangeConflict {
    Forbidden { range: String, kind: ForbiddenKind },
    OtherClass { range: String, class: AddressClass },
}

pub(crate) fn check_range(net: &ipnet::IpNet, class: AddressClass) -> Result<(), RangeConflict> {
    let overlaps =
        |other: ipnet::IpNet| net.contains(&other.network()) || other.contains(&net.network());
    let mut entries: Vec<(ipnet::IpNet, Class)> = Vec::new();
    match net {
        ipnet::IpNet::V4(_) => {
            for (n, p, c) in V4 {
                if let Ok(x) = ipnet::Ipv4Net::new(Ipv4Addr::from(*n), *p) {
                    entries.push((ipnet::IpNet::V4(x), *c));
                }
            }
        }
        ipnet::IpNet::V6(_) => {
            for (n, p, c) in V6 {
                if let Ok(x) = ipnet::Ipv6Net::new(v6(*n), *p) {
                    entries.push((ipnet::IpNet::V6(x), *c));
                }
            }
        }
    }
    for (other, c) in entries {
        if !overlaps(other) {
            continue;
        }
        match c {
            Err(kind) => {
                return Err(RangeConflict::Forbidden {
                    range: other.to_string(),
                    kind,
                });
            }
            Ok(other_class) if other_class != class => {
                return Err(RangeConflict::OtherClass {
                    range: other.to_string(),
                    class: other_class,
                });
            }
            Ok(_) => {}
        }
    }
    for edge in [net.network(), net.broadcast()] {
        match classify(edge) {
            Err(kind) => {
                return Err(RangeConflict::Forbidden {
                    range: edge.to_string(),
                    kind,
                });
            }
            Ok(c) if c != class => {
                return Err(RangeConflict::OtherClass {
                    range: edge.to_string(),
                    class: c,
                });
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use AddressClass::*;

    fn c(s: &str) -> Result<AddressClass, ForbiddenKind> {
        classify(s.parse().unwrap())
    }

    #[test]
    fn ipv4_classes() {
        assert_eq!(c("127.0.0.1"), Ok(Loopback));
        assert_eq!(c("127.255.0.9"), Ok(Loopback));
        assert_eq!(c("169.254.1.1"), Ok(LinkLocal));
        assert_eq!(c("169.254.169.254"), Err(ForbiddenKind::CloudMetadata));
        assert_eq!(c("100.100.100.200"), Err(ForbiddenKind::CloudMetadata));
        assert_eq!(c("168.63.129.16"), Err(ForbiddenKind::CloudMetadata));
        assert_eq!(c("10.1.2.3"), Ok(Private));
        assert_eq!(c("172.31.255.255"), Ok(Private));
        assert_eq!(c("172.32.0.1"), Ok(Public));
        assert_eq!(c("192.168.0.1"), Ok(Private));
        assert_eq!(c("100.64.0.1"), Ok(Private));
        assert_eq!(c("0.0.0.0"), Err(ForbiddenKind::Unspecified));
        assert_eq!(c("0.1.2.3"), Err(ForbiddenKind::Unspecified));
        assert_eq!(c("224.0.0.1"), Err(ForbiddenKind::Multicast));
        assert_eq!(c("255.255.255.255"), Err(ForbiddenKind::Broadcast));
        assert_eq!(c("192.0.2.10"), Err(ForbiddenKind::Reserved));
        assert_eq!(c("8.8.8.8"), Ok(Public));
    }

    #[test]
    fn ipv6_classes_and_embedded_ipv4() {
        assert_eq!(c("::1"), Ok(Loopback));
        assert_eq!(c("::"), Err(ForbiddenKind::Unspecified));
        assert_eq!(c("fe80::1"), Ok(LinkLocal));
        assert_eq!(c("fd12::1"), Ok(Private));
        assert_eq!(c("fd00:ec2::254"), Err(ForbiddenKind::CloudMetadata));
        assert_eq!(c("ff02::1"), Err(ForbiddenKind::Multicast));
        assert_eq!(c("2606:4700::1111"), Ok(Public));
        assert_eq!(c("2001:db8::1"), Err(ForbiddenKind::Reserved));
        assert_eq!(c("::ffff:127.0.0.1"), Ok(Loopback));
        assert_eq!(c("::ffff:10.0.0.1"), Ok(Private));
        assert_eq!(
            c("::ffff:169.254.169.254"),
            Err(ForbiddenKind::CloudMetadata)
        );
        assert_eq!(c("::ffff:8.8.8.8"), Ok(Public));
        assert_eq!(c("::127.0.0.1"), Err(ForbiddenKind::Ipv4Embedding));
        assert_eq!(c("64:ff9b::a9fe:a9fe"), Err(ForbiddenKind::CloudMetadata));
        assert_eq!(c("64:ff9b::7f00:1"), Err(ForbiddenKind::Ipv4Embedding));
        assert_eq!(c("64:ff9b::808:808"), Ok(Public));
        assert_eq!(c("2002:7f00:1::"), Err(ForbiddenKind::Ipv4Embedding));
        assert_eq!(c("2002:a00:1::"), Err(ForbiddenKind::Ipv4Embedding));
        assert_eq!(c("2002:808:808::"), Err(ForbiddenKind::Ipv4Embedding));
    }

    #[test]
    fn canonical_unwraps_mapped_only() {
        assert_eq!(
            canonical_ip("::ffff:1.2.3.4".parse().unwrap()),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical_ip("::1".parse().unwrap()),
            "::1".parse::<IpAddr>().unwrap()
        );
    }
}

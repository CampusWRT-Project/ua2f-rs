//! Each table belongs to exactly one network namespace and one role.
//! A conntrack number is never interchangeable with a tuple hash.
use crate::packet::{TcpPacketInfo, IPPROTO_TCP};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Tuple {
    pub family: u8,
    pub proto: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub sport: u16,
    pub dport: u16,
}
impl Tuple {
    pub fn from_packet(info: &TcpPacketInfo, packet: &[u8]) -> Self {
        let mut src = [0; 16];
        let mut dst = [0; 16];
        let family = if info.dst_key.is_ipv6 != 0 {
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            6
        } else {
            src[..4].copy_from_slice(&packet[12..16]);
            dst[..4].copy_from_slice(&packet[16..20]);
            4
        };
        Self {
            family,
            proto: IPPROTO_TCP,
            src,
            dst,
            sport: info.src_port,
            dport: info.dst_key.dst_port,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum SessionKey {
    Tracked { zone: Option<u16>, id: u32 },
    Fallback { scope: Option<u16>, tuple: Tuple },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Conntrack {
    pub id: Option<u32>,
    pub zone: Option<u16>,
    pub original: Option<Tuple>,
    pub birth: Option<u64>,
    pub mark: Option<u32>,
}
#[derive(Clone, Copy, Debug)]
pub struct Identity {
    pub key: SessionKey,
    pub tuple: Tuple,
    pub birth: Option<u64>,
}
impl Conntrack {
    pub fn identity(self, observed: Tuple) -> Identity {
        let tuple = self.original.unwrap_or(observed);
        let key = match self.id {
            Some(id) => SessionKey::Tracked {
                zone: self.zone,
                id,
            },
            None => SessionKey::Fallback {
                scope: self.zone,
                tuple,
            },
        };
        Identity {
            key,
            tuple,
            birth: self.birth,
        }
    }

    pub fn destroy_identity(self) -> Option<Identity> {
        self.id?;
        Some(self.identity(self.original?))
    }
}

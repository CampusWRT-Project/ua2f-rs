//! Linux nfnetlink_conntrack.h. Never use a successfully parsed prefix.
use super::{nla_align, CTA_ID, CTA_MARK, NLA_TYPE_MASK};
use crate::session_key::{Conntrack, Tuple};

pub(super) fn visit<'a>(
    mut data: &'a [u8],
    mut attr: impl FnMut(u16, &'a [u8]) -> Option<()>,
) -> Option<()> {
    while !data.is_empty() {
        let [a, b, c, d] = *data.first_chunk()?;
        let n = u16::from_ne_bytes([a, b]) as usize;
        attr(u16::from_ne_bytes([c, d]) & NLA_TYPE_MASK, data.get(4..n)?)?;
        if n == data.len() {
            break;
        }
        data = data.get(nla_align(n)..)?;
    }
    Some(())
}

fn one<T>(target: &mut Option<T>, value: T) -> Option<()> {
    target.replace(value).is_none().then_some(())
}

fn tuple(data: &[u8], zone: &mut Option<u16>) -> Option<Option<Tuple>> {
    let (mut ip, mut proto) = (None, None);
    visit(data, |t, v| match t {
        1 => one(&mut ip, v),
        2 => one(&mut proto, v),
        3 => one(zone, u16::from_be_bytes(v.try_into().ok()?)),
        _ => Some(()),
    })?;
    let (mut src, mut dst) = (None, None);
    visit(ip?, |t, v| {
        if !(1..=4).contains(&t) {
            return Some(());
        }
        let (family, n) = if t <= 2 { (4, 4) } else { (6, 16) };
        if v.len() != n {
            return None;
        }
        let mut addr = [0; 16];
        addr[..n].copy_from_slice(v);
        one(if t % 2 == 1 { &mut src } else { &mut dst }, (family, addr))
    })?;
    let (family, src) = src?;
    let (other, dst) = dst?;
    if family != other {
        return None;
    }
    let (mut number, mut sport, mut dport) = (None, None, None);
    visit(proto?, |t, v| match t {
        1 if v.len() == 1 => one(&mut number, v[0]),
        1 => None,
        2 => one(&mut sport, u16::from_be_bytes(v.try_into().ok()?)),
        3 => one(&mut dport, u16::from_be_bytes(v.try_into().ok()?)),
        _ => Some(()),
    })?;
    let proto = number?;
    if !matches!(proto, 6 | 17) {
        return Some(None);
    }
    Some(Some(Tuple {
        family,
        src,
        dst,
        proto,
        sport: sport?,
        dport: dport?,
    }))
}

pub(super) fn parse_ct_attrs(data: &[u8]) -> Option<Conntrack> {
    let mut ct = Conntrack::default();
    let mut seen = 0u32;
    visit(data, |t, v| {
        if matches!(t, 1 | 2 | 8 | 12 | 18 | 20) {
            if seen & (1 << t) != 0 {
                return None;
            }
            seen |= 1 << t;
        }
        match t {
            1 => ct.original = tuple(v, &mut ct.zone)?,
            2 => {
                tuple(v, &mut None)?;
            }
            CTA_ID => ct.id = Some(u32::from_be_bytes(v.try_into().ok()?)),
            CTA_MARK => ct.mark = Some(u32::from_be_bytes(v.try_into().ok()?)),
            18 => one(&mut ct.zone, u16::from_be_bytes(v.try_into().ok()?))?,
            20 => visit(v, |kind, stamp| match kind {
                1 => one(&mut ct.birth, u64::from_be_bytes(stamp.try_into().ok()?)),
                2 if stamp.len() != 8 => None,
                _ => Some(()),
            })?,
            _ => {}
        }
        Some(())
    })?;
    ct.birth = ct.birth.filter(|&v| v != 0);
    Some(ct)
}

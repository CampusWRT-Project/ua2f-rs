//! NFQUEUE and conntrack attribute decoding. Never use a successfully parsed prefix.
use super::{nla_align, CTA_ID, CTA_MARK, NLA_TYPE_MASK};
use super::{NfqPacketView, NFQA_CAP_LEN, NFQA_CT, NFQA_MARK, NFQA_PACKET_HDR, NFQA_PAYLOAD};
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

fn tuple(data: &[u8], zone: &mut Option<u16>, protocol: &mut Option<u8>) -> Option<Option<Tuple>> {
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
    *protocol = Some(proto);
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
    parse_event(data).map(|(ct, _)| ct)
}

pub(super) fn parse_event(data: &[u8]) -> Option<(Conntrack, Option<u8>)> {
    let mut protocol = None;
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
            1 => ct.original = tuple(v, &mut ct.zone, &mut protocol)?,
            2 => {
                tuple(v, &mut None, &mut None)?;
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
    Some((ct, protocol))
}

pub(super) fn parse_nfq_packet(attrs: &[u8], base_offset: usize) -> Option<NfqPacketView> {
    let mut packet_id = None;
    let mut ct = None;
    let mut skb_mark = None;
    let mut payload_range = None;
    let mut original_len = None;
    let mut reply = None;
    let mut bad = false;
    let mut pos = base_offset;
    let malformed = visit(attrs, |kind, v| {
        let start = pos + 4;
        pos += nla_align(v.len() + 4);
        let number = || Some(u32::from_be_bytes(v.try_into().ok()?));
        match kind {
            NFQA_PACKET_HDR => {
                if packet_id.is_some() {
                    bad = true;
                    return None;
                }
                packet_id = Some(u32::from_be_bytes(*v.first_chunk()?));
            }
            NFQA_MARK if skb_mark.is_none() => skb_mark = Some(number()?),
            NFQA_PAYLOAD if payload_range.is_none() => {
                payload_range = Some((start, start + v.len()))
            }
            NFQA_CT if ct.is_none() => ct = Some(parse_ct_attrs(v)?),
            12 if reply.is_none() => reply = Some(number()? >= 3),
            NFQA_CAP_LEN if original_len.is_none() => original_len = Some(number()?),
            NFQA_MARK | NFQA_PAYLOAD | NFQA_CT | 12 | NFQA_CAP_LEN => return None,
            _ => {}
        }
        Some(())
    })
    .is_none();
    if bad {
        return None;
    }
    Some(NfqPacketView {
        packet_id: packet_id?,
        ct: ct.unwrap_or_default(),
        reply: reply.unwrap_or(false),
        malformed,
        skb_mark: skb_mark.unwrap_or(0),
        payload_range,
        original_len,
    })
}

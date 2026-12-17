//! Minimal X.509 DER common-name extraction for PG `cert` authentication.

/// Extract the first Subject CommonName (OID 2.5.4.3) from a DER certificate.
pub(crate) fn common_name(der: &[u8]) -> Option<String> {
    let (tag, cert_body) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs) = read_tlv(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    // Optional [0] version (explicit tag 0xA0).
    if tbs.get(pos).copied() == Some(0xA0) {
        pos += tlv_len(&tbs[pos..])?;
    }
    // serialNumber INTEGER
    pos += tlv_len(tbs.get(pos..)?)?;
    // signature AlgorithmIdentifier SEQUENCE
    pos += tlv_len(tbs.get(pos..)?)?;
    // issuer Name SEQUENCE
    pos += tlv_len(tbs.get(pos..)?)?;
    // validity Validity SEQUENCE
    pos += tlv_len(tbs.get(pos..)?)?;
    // subject Name SEQUENCE
    let (tag, subject) = read_tlv(tbs.get(pos..)?)?;
    if tag != 0x30 {
        return None;
    }
    let mut rdn_pos = 0usize;
    while rdn_pos < subject.len() {
        let (tag, set_body) = read_tlv(&subject[rdn_pos..])?;
        rdn_pos += tlv_len(&subject[rdn_pos..])?;
        if tag != 0x31 {
            continue;
        }
        let mut set_pos = 0usize;
        while set_pos < set_body.len() {
            let (tag, seq_body) = read_tlv(&set_body[set_pos..])?;
            set_pos += tlv_len(&set_body[set_pos..])?;
            if tag != 0x30 {
                continue;
            }
            let (oid_tag, oid) = read_tlv(seq_body)?;
            if oid_tag != 0x06 || oid != [0x55, 0x04, 0x03] {
                continue;
            }
            let rest = &seq_body[tlv_len(seq_body)?..];
            let (val_tag, val) = read_tlv(rest)?;
            let text = match val_tag {
                0x0C | 0x13 | 0x16 => String::from_utf8(val.to_vec()).ok()?,
                0x14 => val.iter().map(|b| *b as char).collect(),
                0x1E => {
                    let units: Vec<u16> = val
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    String::from_utf16(&units).ok()?
                }
                _ => continue,
            };
            return Some(text);
        }
    }
    None
}

fn tlv_len(bytes: &[u8]) -> Option<usize> {
    let first = *bytes.get(1)?;
    if first & 0x80 == 0 {
        return Some(2 + first as usize);
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | *bytes.get(2 + i)? as usize;
    }
    Some(2 + n + len)
}

fn read_tlv(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let tag = *bytes.first()?;
    let first = *bytes.get(1)?;
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *bytes.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    let body = bytes.get(header..end)?;
    Some((tag, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_common_name_from_der() {
        // Minimal hand-built X.509-like structure with subject CN=alice.
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }
        let oid = tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = tlv(0x0C, b"alice");
        let mut attr = oid;
        attr.extend_from_slice(&val);
        let mut rdn = tlv(0x30, &attr);
        let set = tlv(0x31, &rdn);
        rdn = set;
        let subject = tlv(0x30, &rdn);
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&tlv(0x02, &[1]));
        tbs.extend_from_slice(&tlv(0x30, &[]));
        tbs.extend_from_slice(&tlv(0x30, &[]));
        tbs.extend_from_slice(&tlv(0x30, &[]));
        tbs.extend_from_slice(&subject);
        tbs.extend_from_slice(&tlv(0x30, &[]));
        let cert = tlv(0x30, &tlv(0x30, &tbs));
        assert_eq!(common_name(&cert).as_deref(), Some("alice"));
    }
}

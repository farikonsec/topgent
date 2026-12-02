//! The question in an outgoing DNS query, and nothing else from the payload.
//!
//! # Why this reads past the headers
//!
//! Every other part of the capture keeps headers only. A DNS query's name is
//! the exception, for one reason: a name can carry data out (DNS tunnelling,
//! out-of-band callbacks), and on Linux no other unprivileged source names
//! what a process asked for. The capture already holds the first bytes of
//! every frame; the question sits inside them.
//!
//! # What is kept
//!
//! The queried name and its record type, from a packet that is a standard
//! query (QR = 0, opcode 0) sent to port 53. Not the answer, not other
//! sections, not anything from a response. A name is at most 253 characters
//! and each label at most 63, as the protocol allows. A compression pointer in
//! the question is refused: a query has nothing earlier to point to. Bytes
//! outside letters, digits, `-` and `_` become `?`, so a name cannot carry
//! control characters or markup into a report.
//!
//! # What it is not
//!
//! Not a resolver and not a full message parser. DNS over HTTPS or TLS is
//! encrypted and not seen here; a query over TCP is not read either.

/// The DNS header length.
const HEADER: usize = 12;
/// Longest name, in presentation form, the protocol allows.
pub const MAX_NAME: usize = 253;
/// Longest single label.
const MAX_LABEL: usize = 63;

/// One question from one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name asked about, lowercased, without the trailing dot.
    pub name: String,
    /// The record type asked for (1 = A, 28 = AAAA, 16 = TXT and so on).
    pub qtype: u16,
}

/// The first question of a standard DNS query, or `None` for anything else.
#[must_use]
pub fn question(payload: &[u8]) -> Option<Question> {
    let header = payload.get(..HEADER)?;
    let flags = u16::from_be_bytes([*header.get(2)?, *header.get(3)?]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xF;
    let questions = u16::from_be_bytes([*header.get(4)?, *header.get(5)?]);
    if is_response || opcode != 0 || questions == 0 {
        return None;
    }
    let mut at = HEADER;
    let mut name = String::new();
    loop {
        let len = usize::from(*payload.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // 0xC0 and above is a compression pointer; 0x40 to 0xBF is reserved.
        if len > MAX_LABEL {
            return None;
        }
        let label = payload.get(at..at + len)?;
        at += len;
        if !name.is_empty() {
            name.push('.');
        }
        for byte in label {
            let c = byte.to_ascii_lowercase();
            name.push(if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' {
                char::from(c)
            } else {
                '?'
            });
        }
        if name.len() > MAX_NAME {
            return None;
        }
    }
    if name.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([*payload.get(at)?, *payload.get(at + 1)?]);
    Some(Question { name, qtype })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn query(labels: &[&[u8]], qtype: u16, flags: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34];
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for label in labels {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    #[test]
    fn a_standard_query_yields_its_name_and_type() {
        let q = question(&query(&[b"API", b"Example", b"com"], 28, 0x0100)).unwrap();
        assert_eq!(q.name, "api.example.com");
        assert_eq!(q.qtype, 28);
    }

    #[test]
    fn responses_other_opcodes_and_empty_questions_are_refused() {
        assert!(question(&query(&[b"a", b"com"], 1, 0x8180)).is_none());
        assert!(question(&query(&[b"a", b"com"], 1, 0x2800)).is_none());
        let mut none = query(&[b"a", b"com"], 1, 0x0100);
        none[5] = 0;
        assert!(question(&none).is_none());
        assert!(question(&query(&[], 1, 0x0100)).is_none());
    }

    #[test]
    fn pointers_long_labels_and_truncation_are_refused() {
        let mut pointer = query(&[b"a"], 1, 0x0100);
        pointer[12] = 0xC0;
        assert!(question(&pointer).is_none());
        assert!(question(&query(&[&[b'x'; 64]], 1, 0x0100)).is_none());
        let full = query(&[b"abc", b"com"], 1, 0x0100);
        for cut in 0..full.len() - 2 {
            assert!(question(&full[..cut]).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn a_name_past_253_characters_is_refused() {
        let label = [b'a'; 63];
        let labels: Vec<&[u8]> = vec![&label; 5];
        assert!(question(&query(&labels, 1, 0x0100)).is_none());
    }

    #[test]
    fn odd_bytes_become_question_marks() {
        let q = question(&query(&[b"a\x00<b>", b"com"], 16, 0x0100)).unwrap();
        assert_eq!(q.name, "a??b?.com");
    }
}

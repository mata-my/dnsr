//! RFC 5001 Name Server Identifier (`NSID`, option code `3`) echo helper.

use dnsr_proto::{EdnsOptionCode, EdnsOptionRef, MessageView, ResourceLimits};

use crate::cookies::append_edns_option_to_response;

/// Echoes `nsid` into an encoded DNS response's trailing `OPT` record when the client query
/// carried an EDNS(0) `NSID` option (code `3`), respecting the client's advertised UDP payload
/// budget (RFC 6891 section 6.2.5).
///
/// Operators must supply opaque, non-identifying byte strings (never internal hostnames, private
/// IP addresses, or version strings) to avoid topology disclosure to unauthenticated clients.
///
/// Returns the updated response length (unchanged when the client did not request `NSID`, sent
/// no EDNS, the response already carries `NSID`, or appending would exceed budget).
#[must_use]
pub fn apply_nsid_echo(
    nsid: &[u8],
    query_wire: &[u8],
    resp_buf: &mut [u8],
    resp_len: usize,
    max_cap: usize,
) -> usize {
    let Some(client_udp_size) = query_nsid_budget(query_wire) else {
        return resp_len;
    };
    let effective_cap = usize::from(client_udp_size.max(512))
        .min(max_cap)
        .min(resp_buf.len());
    append_edns_option_to_response(
        EdnsOptionCode::NSID,
        nsid,
        resp_buf,
        resp_len,
        effective_cap,
    )
}

fn query_nsid_budget(query_wire: &[u8]) -> Option<u16> {
    let view = MessageView::parse(query_wire, ResourceLimits::DEFAULT).ok()?;
    let opt = view.edns()?;
    let has_nsid = opt.options().any(|o| matches!(o, EdnsOptionRef::Nsid(_)));
    has_nsid.then_some(opt.udp_payload_size())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::{
        EdnsOption, HeaderFlags, MessageBuilder, Name, OptRecord, Question, RecordClass,
        RecordType, ResponseCode, WireWriter,
    };

    use super::*;

    fn build_query(with_nsid: bool, udp_size: Option<u16>) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x5001,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation("nsid.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(sz) = udp_size {
            let mut opt = OptRecord::new(sz);
            if with_nsid {
                opt.push_option(EdnsOption::Nsid(Box::from(&[][..])));
            }
            b.set_edns(&opt).unwrap();
        }
        let len = b.finish().unwrap();
        buf.get(..len).unwrap_or(&[]).to_vec()
    }

    fn build_resp(udp_size: u16) -> ([u8; 512], usize) {
        let mut buf = [0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x5001,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation("nsid.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        b.set_edns(&OptRecord::new(udp_size)).unwrap();
        let len = b.finish().unwrap();
        (buf, len)
    }

    #[test]
    fn nsid_echoed_only_when_requested_and_within_budget() {
        let (mut r1, len1) = build_resp(1232);
        let q_no_edns = build_query(false, None);
        assert_eq!(
            apply_nsid_echo(b"node-1", &q_no_edns, &mut r1, len1, 512),
            len1
        );

        let q_no_nsid = build_query(false, Some(1232));
        assert_eq!(
            apply_nsid_echo(b"node-1", &q_no_nsid, &mut r1, len1, 512),
            len1
        );

        let q_nsid = build_query(true, Some(1232));
        let new_len = apply_nsid_echo(b"node-1", &q_nsid, &mut r1, len1, 512);
        assert_eq!(new_len, len1 + 4 + 6);
        let parsed =
            MessageView::parse(r1.get(..new_len).unwrap_or(&[]), ResourceLimits::DEFAULT).unwrap();
        let mut got = None;
        for opt in parsed.edns().unwrap().options() {
            if let EdnsOptionRef::Nsid(raw) = opt {
                got = Some(raw);
            }
        }
        assert_eq!(got, Some(&b"node-1"[..]));

        // Tight budget rejects appending NSID cleanly.
        let q_tight = build_query(true, Some(512));
        let (mut r2, len2) = build_resp(512);
        assert_eq!(
            apply_nsid_echo(b"node-1", &q_tight, &mut r2, len2, len2 + 5),
            len2
        );
    }
}

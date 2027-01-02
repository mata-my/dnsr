//! OPT/EDNS focus: fuzz bytes are the RDATA of a single OPT RR (class/TTL taken from the input).
#![no_main]
use dnsr_proto::{MessageView, ResourceLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 || data.len() > 60_000 {
        return;
    }
    let (hdr, rdata) = data.split_at(6);
    let mut msg = vec![0xab, 0xcd, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 1];
    msg.extend_from_slice(&[0, 0, 41]); // root owner, TYPE=OPT
    msg.extend_from_slice(&hdr[..2]); // CLASS = UDP payload size
    msg.extend_from_slice(&hdr[2..6]); // TTL = ext rcode, version, flags
    let len = u16::try_from(rdata.len()).unwrap_or(u16::MAX);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(rdata);
    let Ok(view) = MessageView::parse(&msg, ResourceLimits::DEFAULT) else {
        return;
    };
    if let Some(opt) = view.edns() {
        let _ = opt.udp_payload_size();
        let _ = opt.dnssec_ok();
        for o in opt.options() {
            let _ = format!("{o:?}");
        }
        let owned = opt.to_owned_opt();
        let _ = format!("{owned:?}");
    }
    let _ = view.extended_rcode();
});

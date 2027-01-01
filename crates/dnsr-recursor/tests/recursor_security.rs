//! Security regression tests for `dnsr-recursor` bailiwick filtering, budgets, and egress bounds.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use dnsr_cache::ManualClock;
use dnsr_dnssec::{
    DigestType, SigningKeyPair, TrustAnchor, TrustAnchorStore, ValidationStatus, ZoneSigner,
    compute_ds_digest, compute_key_tag,
};
use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};
use dnsr_proto::{
    Ds, HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_recursor::{
    IterativeRecursor, RecursorConfig, RecursorError, RecursorStatus, RootHint, RootHints,
};

const NOW: u32 = 1_700_000_000;
const INCEPTION: u32 = NOW - 3600;
const EXPIRATION: u32 = NOW + 3600;

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn hints(addrs: Vec<IpAddr>) -> RootHints {
    RootHints::new(vec![RootHint::new(name("a.root-servers.net."), addrs)])
}

fn a_rr(owner: &str, ip: Ipv4Addr) -> ResourceRecord {
    ResourceRecord::new(
        name(owner),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(ip),
    )
}

fn ns_rr(zone: &str, ns: &str) -> ResourceRecord {
    ResourceRecord::new(
        name(zone),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(name(ns)),
    )
}

fn cname_rr(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord::new(
        name(owner),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::CNAME(name(target)),
    )
}

fn make_ds(zone: &Name, ksk: &dnsr_proto::Dnskey) -> Ds {
    let digest = compute_ds_digest(zone, ksk, DigestType::SHA256).unwrap();
    Ds {
        key_tag: compute_key_tag(ksk),
        algorithm: ksk.algorithm,
        digest_type: DigestType::SHA256.to_u8(),
        digest: Box::from(digest.as_slice()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_resp(
    req_wire: &[u8],
    override_id: Option<u16>,
    force_lowercase_qname: bool,
    aa: bool,
    rcode: ResponseCode,
    answers: &[ResourceRecord],
    authorities: &[ResourceRecord],
    additionals: &[ResourceRecord],
) -> Vec<u8> {
    let qv = MessageView::parse(req_wire, ResourceLimits::DEFAULT).unwrap();
    let q_ref = qv.questions().next().unwrap();
    let qname = if force_lowercase_qname {
        let mut raw = Vec::new();
        for l in q_ref.qname().labels() {
            raw.push(u8::try_from(l.as_bytes().len()).unwrap());
            raw.extend(l.as_bytes().iter().map(u8::to_ascii_lowercase));
        }
        raw.push(0);
        Name::from_wire_uncompressed(&raw).unwrap()
    } else {
        q_ref.qname().to_owned_name()
    };
    let mut flags = HeaderFlags::response_from(qv.header().flags, rcode);
    flags.set_authoritative(aa);
    flags.set_recursion_available(false);
    let mut buf = vec![0u8; 4096];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        override_id.unwrap_or(qv.header().id),
        flags,
        true,
    )
    .unwrap();
    mb.push_question(&Question::new(qname, q_ref.qtype(), q_ref.qclass()))
        .unwrap();
    for rr in answers {
        assert!(mb.try_push_answer(rr).unwrap());
    }
    for rr in authorities {
        assert!(mb.try_push_authority(rr).unwrap());
    }
    for rr in additionals {
        assert!(mb.try_push_additional(rr).unwrap());
    }
    let len = mb.finish().unwrap();
    buf.truncate(len);
    buf
}

#[derive(Clone)]
struct FnTransport<F>(Arc<F>);

impl<F> DnsTransport for FnTransport<F>
where
    F: Fn(&ExchangeRequest) -> Result<ExchangeResponse, TransportError> + Send + Sync + 'static,
{
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        let res = (self.0)(req);
        async move { res }
    }
}

/// REC-01: TXIDs are CSPRNG (non-sequential) and `enable_0x20` rejects case-mismatched echoes.
#[tokio::test]
async fn rec01_csprng_txids_and_0x20_case_enforcement() {
    let seen_ids = Arc::new(Mutex::new(Vec::<u16>::new()));
    let ids_clone = Arc::clone(&seen_ids);
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        ids_clone.lock().unwrap().push(qv.header().id);
        let wire = build_resp(
            &req.query_wire,
            None,
            false,
            true,
            ResponseCode::NOERROR,
            &[a_rr("a.example.", Ipv4Addr::new(192, 0, 2, 1))],
            &[],
            &[],
        );
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]));
    cfg.qname_minimisation = false;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    for i in 0..8 {
        let q = name(&format!("h{i}.example."));
        let _ = rec.resolve(&q, RecordType::A, NOW).await;
    }
    let ids = seen_ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 8);
    // Must not match the old sequential 0x1000, 0x1001, ... pattern.
    let seq: Vec<u16> = (0x1000..0x1008).collect();
    assert_ne!(ids, seq);
    let unique: HashSet<u16> = ids.into_iter().collect();
    assert!(unique.len() >= 6, "TXIDs lacked entropy: {unique:?}");

    // 0x20 enabled + responder lowercases question -> rejected!
    let bad_case_transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let wire = build_resp(
            &req.query_wire,
            None,
            true,
            true,
            ResponseCode::NOERROR,
            &[a_rr("AbCdEfGhIjKl.example.", Ipv4Addr::new(192, 0, 2, 9))],
            &[],
            &[],
        );
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg_0x20 = RecursorConfig::new(hints(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]));
    cfg_0x20.qname_minimisation = false;
    cfg_0x20.enable_0x20 = true;
    let rec_0x20 =
        IterativeRecursor::new(cfg_0x20, bad_case_transport, Arc::new(ManualClock::new(0)))
            .unwrap();
    let res = rec_0x20
        .resolve(&name("AbCdEfGhIjKl.example."), RecordType::A, NOW)
        .await;
    assert!(
        res.is_err(),
        "expected 0x20 mismatch rejection, got {res:?}"
    );
}

/// REC-02: out-of-bailiwick poison records in answer and authority sections are stripped.
#[tokio::test]
async fn rec02_strips_out_of_bailiwick_poison_records() {
    let root_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let auth_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let wire = if req.server.ip() == root_ip {
            build_resp(
                &req.query_wire,
                None,
                false,
                false,
                ResponseCode::NOERROR,
                &[],
                &[ns_rr("evil.test.", "ns1.evil.test.")],
                &[a_rr("ns1.evil.test.", Ipv4Addr::new(198, 51, 100, 10))],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    a_rr("www.evil.test.", Ipv4Addr::new(198, 51, 100, 77)),
                    a_rr("www.bank.example.", Ipv4Addr::new(6, 6, 6, 6)),
                ],
                &[ns_rr("bank.example.", "ns.attacker.test.")],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![root_ip]));
    cfg.qname_minimisation = false;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    let out = rec
        .resolve(&name("www.evil.test."), RecordType::A, NOW)
        .await
        .unwrap();
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].name, name("www.evil.test."));
    assert!(out.authority.is_empty());
    let _ = auth_ip;
}

/// REC-03: default-on SSRF deny-list blocks loopback, metadata, and RFC 1918 egress.
#[tokio::test]
async fn rec03_blocks_private_loopback_and_metadata_egress_by_default() {
    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
    ] {
        let called = Arc::new(Mutex::new(false));
        let called_c = Arc::clone(&called);
        let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
            *called_c.lock().unwrap() = true;
            Err(TransportError::InvalidResponse("should never be reached")).map(|_: ()| {
                ExchangeResponse {
                    wire: Vec::new(),
                    protocol: req.protocol,
                    elapsed: std::time::Duration::from_millis(1),
                }
            })
        }));
        let cfg = RecursorConfig::new(hints(vec![blocked_ip]));
        assert!(!cfg.allow_private_egress);
        let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
        let res = rec.resolve(&name("www.example."), RecordType::A, NOW).await;
        assert!(matches!(res, Err(RecursorError::NoNameservers)));
        assert!(!*called.lock().unwrap(), "SSRF egress reached {blocked_ip}");
    }
}

/// REC-04: parent DS -> child DNSKEY chain succeeds as Secure while unauthenticated child signer
/// fails closed as Bogus.
#[tokio::test]
async fn rec04_authenticated_parent_ds_chain_and_unanchored_rejection() {
    let root_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let child_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let root_ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let child_ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let root_zone = name(".");
    let child_zone = name("child.test.");
    let target = name("www.child.test.");

    let mut anchors = TrustAnchorStore::new();
    anchors.add(TrustAnchor {
        zone: root_zone.clone(),
        ds: make_ds(&root_zone, root_ksk.dnskey()),
    });

    let child_ds = make_ds(&child_zone, child_ksk.dnskey());
    let ds_rdatas = vec![RData::DS(child_ds.clone())];
    let ds_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &child_zone,
        RecordClass::IN,
        RecordType::DS,
        300,
        &ds_rdatas,
        &root_ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let root_dk_rdatas = vec![RData::DNSKEY(root_ksk.dnskey().clone())];
    let root_dk_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_zone,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &root_dk_rdatas,
        &root_ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let child_dk_rdatas = vec![RData::DNSKEY(child_ksk.dnskey().clone())];
    let child_dk_sig = ZoneSigner::sign_rrset(
        &child_zone,
        &child_zone,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &child_dk_rdatas,
        &child_ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let a_rdatas = vec![RData::A(Ipv4Addr::new(203, 0, 113, 42))];
    let a_sig = ZoneSigner::sign_rrset(
        &child_zone,
        &target,
        RecordClass::IN,
        RecordType::A,
        300,
        &a_rdatas,
        &child_ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();

    // 1. Valid DS chain -> Secure
    let ok_root_dk = root_ksk.dnskey().clone();
    let ok_root_sig = root_dk_sig.clone();
    let ok_child_dk = child_ksk.dnskey().clone();
    let ok_child_sig = child_dk_sig.clone();
    let ok_ds_sig = ds_sig.clone();
    let ok_a_sig = a_sig.clone();
    let transport_ok = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap();
        let wire = if req.server.ip() == root_ip {
            if q.qtype() == RecordType::DNSKEY {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &[
                        ResourceRecord::new(
                            name("."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::DNSKEY(ok_root_dk.clone()),
                        ),
                        ResourceRecord::new(
                            name("."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(ok_root_sig.clone()),
                        ),
                    ],
                    &[],
                    &[],
                )
            } else {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    false,
                    ResponseCode::NOERROR,
                    &[],
                    &[
                        ns_rr("child.test.", "ns1.child.test."),
                        ResourceRecord::new(
                            name("child.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::DS(child_ds.clone()),
                        ),
                        ResourceRecord::new(
                            name("child.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(ok_ds_sig.clone()),
                        ),
                    ],
                    &[a_rr("ns1.child.test.", Ipv4Addr::new(198, 51, 100, 2))],
                )
            }
        } else if q.qtype() == RecordType::DNSKEY {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    ResourceRecord::new(
                        name("child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(ok_child_dk.clone()),
                    ),
                    ResourceRecord::new(
                        name("child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(ok_child_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    a_rr("www.child.test.", Ipv4Addr::new(203, 0, 113, 42)),
                    ResourceRecord::new(
                        name("www.child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(ok_a_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![root_ip]));
    cfg.qname_minimisation = false;
    cfg.validate_dnssec = true;
    cfg.trust_anchors = anchors.clone();
    let rec = IterativeRecursor::new(cfg, transport_ok, Arc::new(ManualClock::new(0))).unwrap();
    let out = rec.resolve(&target, RecordType::A, NOW).await.unwrap();
    assert_eq!(out.validation, ValidationStatus::Secure);
    let _ = child_ip;

    // 2. Referral WITHOUT authenticated DS -> child self-signed DNSKEY must fail closed as Bogus!
    let bad_child_dk = child_ksk.dnskey().clone();
    let bad_child_sig = child_dk_sig;
    let bad_a_sig = a_sig;
    let transport_no_ds = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap();
        let wire = if req.server.ip() == root_ip {
            build_resp(
                &req.query_wire,
                None,
                false,
                false,
                ResponseCode::NOERROR,
                &[],
                &[ns_rr("child.test.", "ns1.child.test.")],
                &[a_rr("ns1.child.test.", Ipv4Addr::new(198, 51, 100, 2))],
            )
        } else if q.qtype() == RecordType::DNSKEY {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    ResourceRecord::new(
                        name("child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(bad_child_dk.clone()),
                    ),
                    ResourceRecord::new(
                        name("child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(bad_child_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    a_rr("www.child.test.", Ipv4Addr::new(203, 0, 113, 42)),
                    ResourceRecord::new(
                        name("www.child.test."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(bad_a_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg_bad = RecursorConfig::new(hints(vec![root_ip]));
    cfg_bad.qname_minimisation = false;
    cfg_bad.validate_dnssec = true;
    cfg_bad.trust_anchors = anchors;
    let rec_bad =
        IterativeRecursor::new(cfg_bad, transport_no_ds, Arc::new(ManualClock::new(0))).unwrap();
    assert!(matches!(
        rec_bad.resolve(&target, RecordType::A, NOW).await,
        Err(RecursorError::BogusDnssec(_))
    ));
}

/// REC-05: an unsigned CNAME hop pointing to a signed target must NOT report `Secure`.
#[tokio::test]
async fn rec05_unsigned_cname_hop_downgrades_signed_target() {
    let server_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let zone = name("signed.test.");
    let target = name("real.signed.test.");
    let a_rdatas = vec![RData::A(Ipv4Addr::new(203, 0, 113, 5))];
    let a_sig = ZoneSigner::sign_rrset(
        &zone,
        &target,
        RecordClass::IN,
        RecordType::A,
        300,
        &a_rdatas,
        &ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let mut anchors = TrustAnchorStore::new();
    anchors.add(TrustAnchor {
        zone: zone.clone(),
        ds: make_ds(&zone, ksk.dnskey()),
    });

    let dk = ksk.dnskey().clone();
    let dk_rdatas = vec![RData::DNSKEY(dk.clone())];
    let dk_sig = ZoneSigner::sign_rrset(
        &zone,
        &zone,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &dk_rdatas,
        &ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap();
        let qn = q.qname().to_owned_name();
        let wire = if qn == name("alias.unsigned.test.") {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[cname_rr("alias.unsigned.test.", "real.signed.test.")],
                &[],
                &[],
            )
        } else if qn == zone && q.qtype() == RecordType::DNSKEY {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    ResourceRecord::new(
                        zone.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(dk.clone()),
                    ),
                    ResourceRecord::new(
                        zone.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(dk_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        } else if req.server.ip() == server_ip && qn == name("real.signed.test.") {
            build_resp(
                &req.query_wire,
                None,
                false,
                false,
                ResponseCode::NOERROR,
                &[],
                &[ns_rr("signed.test.", "ns1.signed.test.")],
                &[a_rr("ns1.signed.test.", Ipv4Addr::new(198, 51, 100, 9))],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    a_rr("real.signed.test.", Ipv4Addr::new(203, 0, 113, 5)),
                    ResourceRecord::new(
                        target.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(a_sig.clone()),
                    ),
                ],
                &[],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![server_ip]));
    cfg.qname_minimisation = false;
    cfg.validate_dnssec = true;
    cfg.trust_anchors = anchors;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    let out = rec
        .resolve(&name("alias.unsigned.test."), RecordType::A, NOW)
        .await
        .unwrap();
    assert_eq!(out.validation, ValidationStatus::Insecure);
}

/// REC-06: mismatched TXID response from a transport is rejected.
#[tokio::test]
async fn rec06_rejects_mismatched_txid_response() {
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let wrong_id = qv.header().id.wrapping_add(1);
        let wire = build_resp(
            &req.query_wire,
            Some(wrong_id),
            false,
            true,
            ResponseCode::NOERROR,
            &[a_rr("spoof.example.", Ipv4Addr::new(6, 6, 6, 6))],
            &[],
            &[],
        );
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]));
    cfg.qname_minimisation = false;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    assert!(matches!(
        rec.resolve(&name("spoof.example."), RecordType::A, NOW)
            .await,
        Err(RecursorError::Transport(
            TransportError::MismatchedId { .. }
        ))
    ));
}

/// REC-07: cyclic glueless NS delegations break immediately instead of looping.
#[tokio::test]
async fn rec07_breaks_cyclic_glueless_delegations() {
    let root_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let qn = qv.questions().next().unwrap().qname().to_owned_name();
        let auth = if qn == name("ns.b.test.") {
            vec![ns_rr("b.test.", "ns.a.test.")]
        } else {
            vec![ns_rr("a.test.", "ns.b.test.")]
        };
        let wire = build_resp(
            &req.query_wire,
            None,
            false,
            false,
            ResponseCode::NOERROR,
            &[],
            &auth,
            &[],
        );
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![root_ip]));
    cfg.qname_minimisation = false;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    let res = rec.resolve(&name("www.a.test."), RecordType::A, NOW).await;
    assert!(res.is_err());
}

/// REC-09: `query_servers` fails over past `SERVFAIL` / `REFUSED` to a healthy sibling NS.
#[tokio::test]
async fn rec09_fails_over_past_servfail_and_refused_siblings() {
    let ns1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ns2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let ns3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    let transport = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let ip = req.server.ip();
        let wire = if ip == ns1 {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::SERVFAIL,
                &[],
                &[],
                &[],
            )
        } else if ip == ns2 {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::REFUSED,
                &[],
                &[],
                &[],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[a_rr("ok.example.", Ipv4Addr::new(203, 0, 113, 33))],
                &[],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg = RecursorConfig::new(hints(vec![ns1, ns2, ns3]));
    cfg.qname_minimisation = false;
    let rec = IterativeRecursor::new(cfg, transport, Arc::new(ManualClock::new(0))).unwrap();
    let out = rec
        .resolve(&name("ok.example."), RecordType::A, NOW)
        .await
        .unwrap();
    assert_eq!(out.status, RecursorStatus::Answer);
    assert_eq!(
        out.records[0].rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 33))
    );
}

/// Regression test for #1342: an attacker returning `[real_KSK, attacker_ZSK]` with stripped or
/// forged `RRSIG(DNSKEY)` MUST fail closed with `RecursorError::BogusDnssec` for `DS`, `A`,
/// `CNAME`, and `SOA`/`NSEC` negative responses.
#[tokio::test]
async fn reviewer_attack_unauthenticated_zsk_cannot_forge_ds_a_cname_or_nsec() {
    let root_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let root_zone = name(".");
    let child_zone = name("child.test.");
    let target = name("www.child.test.");

    let root_ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let attacker_zsk = SigningKeyPair::generate_ed25519(false).unwrap();
    let child_ksk = SigningKeyPair::generate_ed25519(true).unwrap();

    let mut anchors = TrustAnchorStore::new();
    anchors.add(TrustAnchor {
        zone: root_zone.clone(),
        ds: make_ds(&root_zone, root_ksk.dnskey()),
    });

    // Forged DS signed by attacker_zsk (not authenticated by RRSIG(DNSKEY)).
    let forged_ds = make_ds(&child_zone, child_ksk.dnskey());
    let forged_ds_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &child_zone,
        RecordClass::IN,
        RecordType::DS,
        300,
        &[RData::DS(forged_ds.clone())],
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    // Forged RRSIG(DNSKEY) self-signed by attacker_zsk.
    let spoof_dk_rdatas = vec![
        RData::DNSKEY(root_ksk.dnskey().clone()),
        RData::DNSKEY(attacker_zsk.dnskey().clone()),
    ];
    let forged_dk_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_zone,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &spoof_dk_rdatas,
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();

    // 1. DS attack (both stripped and forged RRSIG(DNSKEY)).
    for include_forged_sig in [false, true] {
        let rk = root_ksk.dnskey().clone();
        let az = attacker_zsk.dnskey().clone();
        let fs = forged_ds_sig.clone();
        let fds = forged_ds.clone();
        let fdks = forged_dk_sig.clone();
        let tr = FnTransport(Arc::new(move |req: &ExchangeRequest| {
            let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
            let q = qv.questions().next().unwrap();
            let wire = if req.server.ip() == root_ip && q.qtype() == RecordType::DNSKEY {
                let mut ans = vec![
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(rk.clone()),
                    ),
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(az.clone()),
                    ),
                ];
                if include_forged_sig {
                    ans.push(ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::RRSIG(fdks.clone()),
                    ));
                }
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &ans,
                    &[],
                    &[],
                )
            } else if req.server.ip() == root_ip {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    false,
                    ResponseCode::NOERROR,
                    &[],
                    &[
                        ns_rr("child.test.", "ns1.child.test."),
                        ResourceRecord::new(
                            name("child.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::DS(fds.clone()),
                        ),
                        ResourceRecord::new(
                            name("child.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(fs.clone()),
                        ),
                    ],
                    &[a_rr("ns1.child.test.", Ipv4Addr::new(198, 51, 100, 2))],
                )
            } else {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &[a_rr("www.child.test.", Ipv4Addr::new(6, 6, 6, 6))],
                    &[],
                    &[],
                )
            };
            Ok(ExchangeResponse {
                wire,
                protocol: req.protocol,
                elapsed: std::time::Duration::from_millis(1),
            })
        }));
        let mut cfg = RecursorConfig::new(hints(vec![root_ip]));
        cfg.qname_minimisation = false;
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors.clone();
        let rec = IterativeRecursor::new(cfg, tr, Arc::new(ManualClock::new(0))).unwrap();
        assert!(
            matches!(
                rec.resolve(&target, RecordType::A, NOW).await,
                Err(RecursorError::BogusDnssec(_))
            ),
            "DS attack (forged_sig={include_forged_sig}) must fail closed as Bogus"
        );
    }

    // 2. Forged A and CNAME answers signed by attacker_zsk with stripped RRSIG(DNSKEY).
    let root_a_target = name("www.test.");
    let forged_a_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_a_target,
        RecordClass::IN,
        RecordType::A,
        300,
        &[RData::A(Ipv4Addr::new(6, 6, 6, 6))],
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let forged_cname_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_a_target,
        RecordClass::IN,
        RecordType::CNAME,
        300,
        &[RData::CNAME(name("evil.test."))],
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    for use_cname in [false, true] {
        let rk = root_ksk.dnskey().clone();
        let az = attacker_zsk.dnskey().clone();
        let fas = forged_a_sig.clone();
        let fcs = forged_cname_sig.clone();
        let tr = FnTransport(Arc::new(move |req: &ExchangeRequest| {
            let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
            let q = qv.questions().next().unwrap();
            let wire = if q.qtype() == RecordType::DNSKEY {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &[
                        ResourceRecord::new(
                            name("."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::DNSKEY(rk.clone()),
                        ),
                        ResourceRecord::new(
                            name("."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::DNSKEY(az.clone()),
                        ),
                    ],
                    &[],
                    &[],
                )
            } else if use_cname {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &[
                        cname_rr("www.test.", "evil.test."),
                        ResourceRecord::new(
                            name("www.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(fcs.clone()),
                        ),
                    ],
                    &[],
                    &[],
                )
            } else {
                build_resp(
                    &req.query_wire,
                    None,
                    false,
                    true,
                    ResponseCode::NOERROR,
                    &[
                        a_rr("www.test.", Ipv4Addr::new(6, 6, 6, 6)),
                        ResourceRecord::new(
                            name("www.test."),
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(fas.clone()),
                        ),
                    ],
                    &[],
                    &[],
                )
            };
            Ok(ExchangeResponse {
                wire,
                protocol: req.protocol,
                elapsed: std::time::Duration::from_millis(1),
            })
        }));
        let mut cfg = RecursorConfig::new(hints(vec![root_ip]));
        cfg.qname_minimisation = false;
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors.clone();
        let rec = IterativeRecursor::new(cfg, tr, Arc::new(ManualClock::new(0))).unwrap();
        assert!(
            matches!(
                rec.resolve(&root_a_target, RecordType::A, NOW).await,
                Err(RecursorError::BogusDnssec(_))
            ),
            "answer attack (use_cname={use_cname}) must fail closed as Bogus"
        );
    }

    // 3. Forged SOA/NSEC NXDOMAIN signed by attacker_zsk with stripped RRSIG(DNSKEY).
    let soa_data = RData::SOA(dnsr_proto::Soa {
        mname: name("a.root-servers.net."),
        rname: name("hm.root-servers.net."),
        serial: dnsr_proto::Serial::new(1),
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    });
    let forged_soa_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_zone,
        RecordClass::IN,
        RecordType::SOA,
        60,
        std::slice::from_ref(&soa_data),
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let nsec_data = RData::NSEC(dnsr_proto::Nsec {
        next_domain_name: name("."),
        type_bitmaps: dnsr_proto::TypeBitmap::from_wire_nsec(&[0, 1, 0x02]).unwrap(),
    });
    let forged_nsec_sig = ZoneSigner::sign_rrset(
        &root_zone,
        &root_zone,
        RecordClass::IN,
        RecordType::NSEC,
        60,
        std::slice::from_ref(&nsec_data),
        &attacker_zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let rk = root_ksk.dnskey().clone();
    let az = attacker_zsk.dnskey().clone();
    let tr_neg = FnTransport(Arc::new(move |req: &ExchangeRequest| {
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap();
        let wire = if q.qtype() == RecordType::DNSKEY {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NOERROR,
                &[
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(rk.clone()),
                    ),
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::DNSKEY(az.clone()),
                    ),
                ],
                &[],
                &[],
            )
        } else {
            build_resp(
                &req.query_wire,
                None,
                false,
                true,
                ResponseCode::NXDOMAIN,
                &[],
                &[
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        soa_data.clone(),
                    ),
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::RRSIG(forged_soa_sig.clone()),
                    ),
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        nsec_data.clone(),
                    ),
                    ResourceRecord::new(
                        name("."),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::RRSIG(forged_nsec_sig.clone()),
                    ),
                ],
                &[],
            )
        };
        Ok(ExchangeResponse {
            wire,
            protocol: req.protocol,
            elapsed: std::time::Duration::from_millis(1),
        })
    }));
    let mut cfg_neg = RecursorConfig::new(hints(vec![root_ip]));
    cfg_neg.qname_minimisation = false;
    cfg_neg.validate_dnssec = true;
    cfg_neg.trust_anchors = anchors;
    let rec_neg = IterativeRecursor::new(cfg_neg, tr_neg, Arc::new(ManualClock::new(0))).unwrap();
    assert!(matches!(
        rec_neg
            .resolve(&name("missing.test."), RecordType::A, NOW)
            .await,
        Err(RecursorError::BogusDnssec(_))
    ));
}

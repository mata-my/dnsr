//! Live RFC 2136 dynamic DNS `UPDATE` handler wired into [`crate::DnsRuntime`].

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use dnsr_authoritative::{DnsView, UpdateAcl, apply_rfc2136_update};
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_observe::{BoundedEventQueue, EventLevel, MetricsRegistry, OperationalEvent};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, Name, OperationCode, RecordClass, ResourceLimits, ResponseCode,
    WireCursor, WireWriter,
};
use dnsr_service::DecisionLog;
use dnsr_zone::{ZoneDocument, ZoneLimits, ZoneSnapshot, decode_base64, format_zone};

use crate::config::{ResolvedUpdateAclConfig, current_epoch_secs, normalize_bundle_key};
use crate::runtime::{ServingSnapshot, build_pipeline, persist_lkg_snapshot};
use crate::secondary::apply_one_secondary_snapshot;

/// Shared mutable publication context for live RFC 2136 dynamic updates.
pub(crate) struct UpdateContext<'a> {
    pub(crate) snapshot: &'a Arc<RwLock<Arc<ServingSnapshot>>>,
    pub(crate) snapshot_epoch: &'a Arc<AtomicU64>,
    pub(crate) publish_lock: &'a Arc<Mutex<()>>,
    pub(crate) decision_log: &'a Arc<DecisionLog>,
    pub(crate) metrics: &'a Arc<MetricsRegistry>,
    pub(crate) events: &'a Arc<BoundedEventQueue>,
}

/// Handles an inbound RFC 2136 `OPCODE == UPDATE` request on UDP or TCP.
///
/// Returns `None` when the incoming packet is not an `UPDATE` request.
#[must_use]
pub(crate) fn handle_inbound_update(
    ctx: &UpdateContext<'_>,
    peer_ip: IpAddr,
    query_wire: &[u8],
    resp_buf: &mut [u8],
) -> Option<usize> {
    if query_wire
        .get(2)
        .is_none_or(|&b| ((b >> 3) & 0x0f) != OperationCode::UPDATE.to_u8())
    {
        return None;
    }

    let req_id = query_wire
        .get(..2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_be_bytes);

    let _publish_guard = ctx
        .publish_lock
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let current = Arc::clone(&ctx.snapshot.read().unwrap_or_else(|err| err.into_inner()));

    if current.config.update_acls.is_empty() {
        return encode_simple_update_reply(req_id, ResponseCode::REFUSED, resp_buf);
    }

    let Some(zname) = extract_update_zone_name(query_wire) else {
        return encode_simple_update_reply(req_id, ResponseCode::FORMERR, resp_buf);
    };

    // Scope ACL resolution strictly to the client's matched view (INV-011).
    let Some(matched_view) = current.router.select(peer_ip) else {
        return encode_simple_update_reply(req_id, ResponseCode::NOTAUTH, resp_buf);
    };
    let matched_view_name = matched_view.name();
    let default_view_name = current.router.default_view().map(DnsView::name);

    let matching_cfgs: Vec<&ResolvedUpdateAclConfig> = current
        .config
        .update_acls
        .iter()
        .filter(|a| {
            a.zone == zname
                && match a.view.as_deref() {
                    Some(v) => v == matched_view_name,
                    None => default_view_name == Some(matched_view_name),
                }
        })
        .collect();
    if matching_cfgs.is_empty() {
        return encode_simple_update_reply(req_id, ResponseCode::NOTAUTH, resp_buf);
    }

    let target_view_name = Some(matched_view_name);
    let Some(zone_snap) = matched_view.engine().catalog().get_exact(&zname) else {
        return encode_simple_update_reply(req_id, ResponseCode::NOTAUTH, resp_buf);
    };

    let mut acls: Vec<UpdateAcl> = Vec::with_capacity(matching_cfgs.len());
    let mut tsig_keys: Vec<TsigKey> = Vec::with_capacity(matching_cfgs.len());
    for cfg in &matching_cfgs {
        acls.push(UpdateAcl {
            zone: cfg.zone.clone(),
            key_name: cfg.key_name.clone(),
            scope: cfg.scope.clone(),
            allowed_types: cfg.allowed_types.clone(),
        });
        if let Some(ref b64) = cfg.tsig_secret_b64
            && let Ok(secret) = decode_base64(b64)
            && let Some(alg) = parse_tsig_alg(&cfg.tsig_algorithm)
            && let Ok(key) = TsigKey::new(cfg.key_name.clone(), alg, secret)
        {
            tsig_keys.push(key);
        }
    }

    let now = current_epoch_secs();
    let next_gen_id = zone_snap.generation().id.saturating_add(1);
    let outcome = apply_rfc2136_update(&zone_snap, query_wire, &acls, &tsig_keys, now, next_gen_id);

    if let Some(updated_snap) = outcome.updated_snapshot {
        let (next_router, view_name_key) = match apply_one_secondary_snapshot(
            &current.router,
            &current.config,
            target_view_name,
            &zname,
            Arc::clone(&updated_snap),
        ) {
            Ok(res) => res,
            Err(_) => {
                return encode_simple_update_reply(req_id, ResponseCode::SERVFAIL, resp_buf);
            }
        };
        let next_router = Arc::new(next_router);

        let (pipeline, next_caches) = if current.pipeline.is_some() {
            match build_pipeline(
                &current.config,
                Arc::clone(&next_router),
                current.compiled_profiles.to_vec(),
                Arc::clone(ctx.decision_log),
                &current.resolver_caches,
            ) {
                Ok(res) => res,
                Err(_) => {
                    return encode_simple_update_reply(req_id, ResponseCode::SERVFAIL, resp_buf);
                }
            }
        } else {
            (None, current.resolver_caches.clone())
        };

        let mut next_gens = current.zone_generations.as_ref().clone();
        next_gens.insert(
            (view_name_key.clone(), zname.clone(), RecordClass::IN),
            updated_snap.generation(),
        );

        let mut next_inlined_zones = current.inlined_zones.as_ref().clone();
        if let Some(zone_text) = format_snapshot_text(&updated_snap)
            && let Some(bundle_key) = find_zone_bundle_key(&current, &view_name_key, &zname)
        {
            next_inlined_zones.insert(bundle_key, zone_text);
        }

        let next_pub_rev = current.publication_revision.saturating_add(1);
        let next_snapshot = Arc::new(ServingSnapshot {
            revision: next_pub_rev,
            publication_revision: next_pub_rev,
            content_revision: current.content_revision.saturating_add(1),
            published_at_epoch_secs: now,
            config: Arc::clone(&current.config),
            router: next_router,
            zone_generations: Arc::new(next_gens),
            zone_states: Arc::clone(&current.zone_states),
            pipeline,
            resolver_caches: next_caches,
            secondary_snapshots: Arc::clone(&current.secondary_snapshots),
            compiled_profiles: Arc::clone(&current.compiled_profiles),
            inlined_zones: Arc::new(next_inlined_zones),
            inlined_rpz: Arc::clone(&current.inlined_rpz),
        });
        {
            let mut guard = ctx.snapshot.write().unwrap_or_else(|err| err.into_inner());
            *guard = Arc::clone(&next_snapshot);
        }
        ctx.snapshot_epoch.fetch_add(1, Ordering::Release);
        persist_lkg_snapshot(ctx.metrics, ctx.events, &next_snapshot, now);
        let _ = ctx.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Info,
            category: "update",
            message: format!(
                "applied RFC 2136 UPDATE to `{zname}` (serial {})",
                updated_snap.generation().serial.to_u32()
            ),
        });
    }

    let len = outcome.response_wire.len();
    let dst = resp_buf.get_mut(..len)?;
    dst.copy_from_slice(&outcome.response_wire);
    Some(len)
}

fn extract_update_zone_name(query_wire: &[u8]) -> Option<Name> {
    let mut cursor = WireCursor::with_offset(query_wire, 12, ResourceLimits::DEFAULT).ok()?;
    Some(cursor.read_name().ok()?.to_owned_name())
}

fn find_zone_bundle_key(snap: &ServingSnapshot, view_name: &str, origin: &Name) -> Option<String> {
    for view in &snap.config.views {
        if view.name == view_name {
            for z in &view.zones {
                if z.origin == *origin && z.class == RecordClass::IN {
                    return Some(normalize_bundle_key(&z.file));
                }
            }
        }
    }
    None
}

fn format_snapshot_text(snap: &ZoneSnapshot) -> Option<String> {
    let mut doc = ZoneDocument::new(snap.origin().clone(), snap.class(), ZoneLimits::DEFAULT);
    for node in snap.nodes() {
        for rrset in &node.rrsets {
            for rr in rrset.to_records() {
                doc.push_record(rr).ok()?;
            }
        }
    }
    format_zone(&doc).ok()
}

fn parse_tsig_alg(alg: &str) -> Option<TsigAlgorithm> {
    match alg
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "hmac-sha256" => Some(TsigAlgorithm::HmacSha256),
        "hmac-sha384" => Some(TsigAlgorithm::HmacSha384),
        "hmac-sha512" => Some(TsigAlgorithm::HmacSha512),
        _ => None,
    }
}

fn encode_simple_update_reply(id: u16, rcode: ResponseCode, resp_buf: &mut [u8]) -> Option<usize> {
    let mut flags = HeaderFlags::response_from(HeaderFlags::query(false), rcode);
    flags.set_opcode(OperationCode::UPDATE);
    MessageBuilder::new(
        WireWriter::new(resp_buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )
    .and_then(MessageBuilder::finish)
    .ok()
}

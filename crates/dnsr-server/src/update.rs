//! Live RFC 2136 dynamic DNS `UPDATE` handler wired into [`crate::DnsRuntime`].

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dnsr_authoritative::{DnsView, UpdateAcl, ViewRouter, apply_rfc2136_update};
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_observe::EventLevel;
use dnsr_proto::{
    HeaderFlags, MessageBuilder, Name, OperationCode, RData, RecordClass, RecordType,
    ResourceLimits, ResponseCode, Serial, WireCursor, WireWriter,
};
use dnsr_service::DecisionLog;
use dnsr_zone::{
    ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot, decode_base64,
    format_zone, parse_zone,
};

use crate::config::{
    CompiledZoneState, ResolvedConfig, ResolvedUpdateAclConfig, ZoneGenMap, ZoneOwnership,
    ZoneStateMap, current_epoch_secs, normalize_bundle_key,
};
use crate::error::ServerError;
use crate::publish::PublicationCoordinator;
use crate::recovery::write_text_atomic_durable;
use crate::runtime::{ServingSnapshot, build_pipeline};
use crate::secondary::{apply_one_secondary_snapshot, sanitized_zone_filename};

/// Live dynamic primary snapshots paired with their formatted master-file text.
pub(crate) type DynamicSnapshotMap = BTreeMap<(String, Name), (Arc<ZoneSnapshot>, String)>;

/// Returns the durable on-disk path for a dynamic primary zone `(view_name, origin)`.
pub(crate) fn dynamic_zone_path(dir: &Path, view_name: &str, origin: &Name) -> PathBuf {
    let view_safe: String = view_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    dir.join(format!("{view_safe}__{}", sanitized_zone_filename(origin)))
}

fn extract_snapshot_soa_serial(snap: &ZoneSnapshot) -> Option<Serial> {
    let rrset = snap.lookup_exact_borrowed(snap.origin().as_name_ref(), RecordType::SOA)?;
    rrset.rdata().iter().find_map(|rd| match rd {
        RData::SOA(soa) => Some(soa.serial),
        _ => None,
    })
}

/// Loads persisted dynamic primary zone files from `cfg.effective_dynamic_state_dir()` on startup
/// whenever their SOA serial is `>=` the compiled static seed serial (RFC 1982).
///
/// Surfaces unreadable, unparseable, or invalid persisted files as `EventLevel::Error` entries
/// rather than silently discarding them.
#[allow(clippy::type_complexity)]
pub(crate) fn load_persisted_dynamic_snapshots(
    cfg: &ResolvedConfig,
    base_router: &ViewRouter,
    base_gens: &ZoneGenMap,
    base_states: &ZoneStateMap,
    base_inlined: &BTreeMap<String, String>,
    now: u64,
) -> Result<
    (
        ViewRouter,
        ZoneGenMap,
        ZoneStateMap,
        DynamicSnapshotMap,
        BTreeMap<String, String>,
        Vec<(EventLevel, String)>,
    ),
    ServerError,
> {
    let mut router = base_router.clone();
    let mut gens = base_gens.clone();
    let mut states = base_states.clone();
    let mut dyn_map: DynamicSnapshotMap = BTreeMap::new();
    let mut inlined = base_inlined.clone();
    let mut notes = Vec::new();

    let Some(dir) = cfg.effective_dynamic_state_dir() else {
        return Ok((router, gens, states, dyn_map, inlined, notes));
    };
    if !dir.is_dir() {
        return Ok((router, gens, states, dyn_map, inlined, notes));
    }

    for view_cfg in &cfg.views {
        for z in &view_cfg.zones {
            if z.class != RecordClass::IN
                || cfg.zone_ownership(&view_cfg.name, &z.origin) != ZoneOwnership::DynamicPrimary
            {
                continue;
            }
            let path = dynamic_zone_path(&dir, &view_cfg.name, &z.origin);
            if !path.is_file() {
                continue;
            }
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(err) => {
                    notes.push((
                        EventLevel::Error,
                        format!(
                            "failed to read persisted dynamic zone `{}`: {err}",
                            path.display()
                        ),
                    ));
                    continue;
                }
            };
            let doc = match parse_zone(&text, &z.origin, RecordClass::IN, ZoneLimits::DEFAULT) {
                Ok(d) => d,
                Err(err) => {
                    notes.push((
                        EventLevel::Error,
                        format!(
                            "failed to parse persisted dynamic zone `{}`: {err}",
                            path.display()
                        ),
                    ));
                    continue;
                }
            };
            let Some(persisted_serial) = doc.records().iter().find_map(|rr| match &rr.rdata {
                RData::SOA(soa) if rr.name == z.origin => Some(soa.serial),
                _ => None,
            }) else {
                notes.push((
                    EventLevel::Error,
                    format!(
                        "persisted dynamic zone `{}` is missing an apex SOA record",
                        path.display()
                    ),
                ));
                continue;
            };
            let key = (view_cfg.name.clone(), z.origin.clone(), RecordClass::IN);
            let seed_serial = states.get(&key).map(|s| s.generation.serial);
            let should_load = match seed_serial {
                Some(seed) => matches!(
                    persisted_serial.rfc1982_cmp(seed),
                    Some(Ordering::Greater | Ordering::Equal)
                ),
                None => true,
            };
            if !should_load {
                continue;
            }
            let gen_id = states
                .get(&key)
                .map_or(1, |s| s.generation.id.saturating_add(1));
            let generation = ZoneGeneration::new(gen_id, persisted_serial, now);
            let snap = match compile_snapshot(&doc, generation, ZoneLimits::DEFAULT) {
                Ok(s) => s,
                Err(err) => {
                    notes.push((
                        EventLevel::Error,
                        format!(
                            "failed to compile persisted dynamic zone `{}`: {err}",
                            path.display()
                        ),
                    ));
                    continue;
                }
            };
            let (next_router, _) = apply_one_secondary_snapshot(
                &router,
                cfg,
                Some(&view_cfg.name),
                &z.origin,
                Arc::clone(&snap),
            )?;
            router = next_router;
            gens.insert(key.clone(), generation);
            states.insert(
                key,
                CompiledZoneState {
                    content: Arc::from(text.as_str()),
                    generation,
                    snapshot: Arc::clone(&snap),
                },
            );
            inlined.insert(normalize_bundle_key(&z.file), text.clone());
            dyn_map.insert((view_cfg.name.clone(), z.origin.clone()), (snap, text));
            notes.push((
                EventLevel::Info,
                format!(
                    "restored dynamic primary `{}` in view `{}` at serial {}",
                    z.origin,
                    view_cfg.name,
                    persisted_serial.to_u32()
                ),
            ));
        }
    }

    Ok((router, gens, states, dyn_map, inlined, notes))
}

/// Preserves live dynamic primary snapshots across config/policy reloads unless the static seed
/// file carries a strictly greater RFC 1982 SOA serial.
///
/// Returns deferred `(path, content)` writes to be flushed ONLY after all reload validation
/// (including `build_pipeline` and TLS `prepare_cert`) succeeds.
#[allow(clippy::type_complexity)]
pub(crate) fn apply_dynamic_snapshots_on_reload(
    current_dyn: &DynamicSnapshotMap,
    new_cfg: &ResolvedConfig,
    base_router: &ViewRouter,
    base_gens: &ZoneGenMap,
    base_states: &ZoneStateMap,
    base_inlined: &BTreeMap<String, String>,
) -> Result<
    (
        ViewRouter,
        ZoneGenMap,
        ZoneStateMap,
        DynamicSnapshotMap,
        BTreeMap<String, String>,
        Vec<(PathBuf, String)>,
    ),
    ServerError,
> {
    let mut router = base_router.clone();
    let mut gens = base_gens.clone();
    let mut states = base_states.clone();
    let mut next_dyn: DynamicSnapshotMap = BTreeMap::new();
    let mut inlined = base_inlined.clone();
    let mut pending_writes: Vec<(PathBuf, String)> = Vec::new();
    let durable_dir = new_cfg.effective_dynamic_state_dir();

    for ((view_name, origin), (dyn_snap, dyn_text)) in current_dyn {
        if new_cfg.zone_ownership(view_name, origin) != ZoneOwnership::DynamicPrimary {
            continue;
        }
        let key = (view_name.clone(), origin.clone(), RecordClass::IN);
        let dyn_serial =
            extract_snapshot_soa_serial(dyn_snap).unwrap_or_else(|| dyn_snap.generation().serial);
        let seed_state = states.get(&key);
        let seed_is_newer = seed_state.is_some_and(|seed| {
            seed.generation.serial.rfc1982_cmp(dyn_serial) == Some(Ordering::Greater)
        });
        if seed_is_newer {
            // Defer durable overwrite until pipeline + TLS certificate preparation succeed.
            if let (Some(dir), Some(seed)) = (&durable_dir, seed_state) {
                pending_writes.push((
                    dynamic_zone_path(dir, view_name, origin),
                    seed.content.to_string(),
                ));
            }
            continue;
        }

        let (next_router, _) = apply_one_secondary_snapshot(
            &router,
            new_cfg,
            Some(view_name),
            origin,
            Arc::clone(dyn_snap),
        )?;
        router = next_router;
        gens.insert(key.clone(), dyn_snap.generation());
        states.insert(
            key,
            CompiledZoneState {
                content: Arc::from(dyn_text.as_str()),
                generation: dyn_snap.generation(),
                snapshot: Arc::clone(dyn_snap),
            },
        );
        if let Some(bundle_key) = find_zone_bundle_key_in_cfg(new_cfg, view_name, origin) {
            inlined.insert(bundle_key, dyn_text.clone());
        }
        next_dyn.insert(
            (view_name.clone(), origin.clone()),
            (Arc::clone(dyn_snap), dyn_text.clone()),
        );
    }

    Ok((router, gens, states, next_dyn, inlined, pending_writes))
}

/// Synchronizes durable dynamic zone files on disk after a rollback so an ordinary restart
/// reflects the rolled-back dynamic zone state.
pub(crate) fn sync_dynamic_files_on_rollback(
    dir: &Path,
    replaced: &DynamicSnapshotMap,
    restored: &DynamicSnapshotMap,
) -> std::io::Result<()> {
    for (view_name, origin) in replaced.keys() {
        if !restored.contains_key(&(view_name.clone(), origin.clone())) {
            let path = dynamic_zone_path(dir, view_name, origin);
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
        }
    }
    for ((view_name, origin), (_snap, text)) in restored {
        let path = dynamic_zone_path(dir, view_name, origin);
        write_text_atomic_durable(&path, text)?;
    }
    Ok(())
}

/// Shared mutable publication context for live RFC 2136 dynamic updates.
pub(crate) struct UpdateContext<'a> {
    pub(crate) publisher: &'a Arc<PublicationCoordinator>,
    pub(crate) decision_log: &'a Arc<DecisionLog>,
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

    let publish_guard = ctx.publisher.lock();
    let current = ctx.publisher.active_snapshot();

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

        let Some(zone_text) = format_snapshot_text(&updated_snap) else {
            return encode_simple_update_reply(req_id, ResponseCode::SERVFAIL, resp_buf);
        };

        // Persist durably BEFORE publishing when dynamic persistence is enabled.
        if let Some(ref dyn_dir) = current.config.effective_dynamic_state_dir() {
            let path = dynamic_zone_path(dyn_dir, &view_name_key, &zname);
            if write_text_atomic_durable(&path, &zone_text).is_err() {
                return encode_simple_update_reply(req_id, ResponseCode::SERVFAIL, resp_buf);
            }
        }

        let mut next_gens = current.zone_generations.as_ref().clone();
        let state_key = (view_name_key.clone(), zname.clone(), RecordClass::IN);
        next_gens.insert(state_key.clone(), updated_snap.generation());

        let mut next_zone_states = current.zone_states.as_ref().clone();
        next_zone_states.insert(
            state_key,
            CompiledZoneState {
                content: Arc::from(zone_text.as_str()),
                generation: updated_snap.generation(),
                snapshot: Arc::clone(&updated_snap),
            },
        );

        let mut next_inlined_zones = current.inlined_zones.as_ref().clone();
        if let Some(bundle_key) =
            find_zone_bundle_key_in_cfg(&current.config, &view_name_key, &zname)
        {
            next_inlined_zones.insert(bundle_key, zone_text.clone());
        }

        let mut next_dynamic = current.dynamic_snapshots.as_ref().clone();
        next_dynamic.insert(
            (view_name_key, zname.clone()),
            (Arc::clone(&updated_snap), zone_text),
        );

        let zone_count = next_gens.len();
        let next_snapshot = ServingSnapshot {
            revision: 0,
            publication_revision: 0,
            content_revision: 0,
            published_at_epoch_secs: now,
            config: Arc::clone(&current.config),
            router: next_router,
            zone_generations: Arc::new(next_gens),
            zone_states: Arc::new(next_zone_states),
            pipeline,
            resolver_caches: next_caches,
            secondary_snapshots: Arc::clone(&current.secondary_snapshots),
            expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
            dynamic_snapshots: Arc::new(next_dynamic),
            compiled_profiles: Arc::clone(&current.compiled_profiles),
            inlined_zones: Arc::new(next_inlined_zones),
            inlined_rpz: Arc::clone(&current.inlined_rpz),
        };
        let _ = ctx.publisher.commit_new_content_locked(
            &publish_guard,
            current,
            next_snapshot,
            now,
            zone_count,
            false,
            true,
            "update",
            format!(
                "applied RFC 2136 UPDATE to `{zname}` (serial {})",
                updated_snap.generation().serial.to_u32()
            ),
        );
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

fn find_zone_bundle_key_in_cfg(
    cfg: &ResolvedConfig,
    view_name: &str,
    origin: &Name,
) -> Option<String> {
    for view in &cfg.views {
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

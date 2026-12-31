//! Automated secondary zone replication scheduler (`NOTIFY` + SOA timers + atomic persistence).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AxfrLimits, ChaosIdentity, DnsView, SecondaryAction,
    SecondaryState, ViewRouter, axfr_fetch, build_notify_ack, parse_notify,
};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, verify_message};
use dnsr_observe::{BoundedEventQueue, EventLevel, MetricsRegistry, OperationalEvent};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OperationCode, RData, RecordClass, RecordType,
    ResourceLimits, ResponseCode, Soa, WireWriter,
};
use dnsr_service::DecisionLog;
use dnsr_zone::{
    ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    decode_base64, format_zone, parse_zone,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{ResolvedConfig, ResolvedSecondaryZoneConfig, ZoneGenMap, current_epoch_secs};
use crate::error::ServerError;
use crate::runtime::{ServingSnapshot, build_pipeline};

/// Map of active replicated secondary zone snapshots keyed by `(optional view name, origin)`.
pub(crate) type SecondarySnapshotMap = BTreeMap<(Option<String>, Name), Arc<ZoneSnapshot>>;

const DEFAULT_AXFR_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_TICK: Duration = Duration::from_millis(200);
const NOTIFY_CHANNEL_CAP: usize = 64;

/// Handle to the running secondary scheduler task and inbound `NOTIFY` wakeup channel.
#[derive(Debug)]
pub struct SecondaryRuntimeHandle {
    notify_tx: mpsc::Sender<Name>,
    task: JoinHandle<()>,
}

impl SecondaryRuntimeHandle {
    /// Returns a clone of the bounded `NOTIFY` wakeup sender.
    #[must_use]
    pub fn notify_sender(&self) -> mpsc::Sender<Name> {
        self.notify_tx.clone()
    }

    /// Waits for the background replication task to exit cleanly after shutdown is signaled.
    pub async fn shutdown(self) {
        let _ = self.task.await;
    }
}

/// Shared mutable publication context passed from [`crate::DnsRuntime`] to [`spawn_secondary_scheduler`].
pub struct SecondaryContext {
    pub(crate) zones: Arc<[ResolvedSecondaryZoneConfig]>,
    pub(crate) snapshot: Arc<RwLock<Arc<ServingSnapshot>>>,
    pub(crate) snapshot_epoch: Arc<AtomicU64>,
    pub(crate) publish_lock: Arc<Mutex<()>>,
    pub(crate) decision_log: Arc<DecisionLog>,
    pub(crate) metrics: Arc<MetricsRegistry>,
    pub(crate) events: Arc<BoundedEventQueue>,
}

/// Maps a zone origin [`Name`] to a safe, deterministic filename (`<origin>.zone`).
#[must_use]
pub fn sanitized_zone_filename(origin: &Name) -> String {
    let raw = origin.to_string();
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty() {
        return String::from("root.zone");
    }
    let mut out = String::with_capacity(trimmed.len().saturating_add(5));
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    out.push_str(".zone");
    out
}

/// Resolves the optional persisted zone file path for `cfg`.
#[must_use]
pub fn zone_file_path(cfg: &ResolvedSecondaryZoneConfig) -> PathBuf {
    cfg.storage_dir.join(sanitized_zone_filename(&cfg.origin))
}

/// Constructs a [`TsigKey`] from `cfg` when all TSIG parameters (including secret) are present.
pub fn parse_tsig_key(cfg: &ResolvedSecondaryZoneConfig) -> Result<Option<TsigKey>, ServerError> {
    let Some(ref key_name) = cfg.tsig_key_name else {
        return Ok(None);
    };
    let Some(ref alg_str) = cfg.tsig_algorithm else {
        return Err(ServerError::ConfigValidation(format!(
            "secondary_zones `{}` missing tsig_algorithm",
            cfg.origin
        )));
    };
    let Some(ref secret_b64) = cfg.tsig_secret_b64 else {
        return Err(ServerError::ConfigValidation(format!(
            "secondary_zones `{}` missing tsig_secret_b64",
            cfg.origin
        )));
    };
    let alg = match alg_str
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "hmac-sha256" => TsigAlgorithm::HmacSha256,
        "hmac-sha384" => TsigAlgorithm::HmacSha384,
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        other => {
            return Err(ServerError::ConfigValidation(format!(
                "secondary_zones `{}` unsupported tsig_algorithm `{other}`",
                cfg.origin
            )));
        }
    };
    let secret = decode_base64(secret_b64).map_err(|err| {
        ServerError::ConfigValidation(format!(
            "secondary_zones `{}` invalid tsig_secret_b64: {err}",
            cfg.origin
        ))
    })?;
    let key = TsigKey::new(key_name.clone(), alg, secret).map_err(|err| {
        ServerError::ConfigValidation(format!(
            "secondary_zones `{}` invalid TSIG key: {err}",
            cfg.origin
        ))
    })?;
    Ok(Some(key))
}

/// Handles an inbound RFC 1996 `NOTIFY` packet, verifying primary authorization (and TSIG when
/// configured), triggering an immediate refresh wakeup, and encoding the reply into `resp_buf`.
///
/// Returns `None` when the incoming packet is not an `OPCODE == NOTIFY` request.
#[must_use]
pub fn handle_inbound_notify(
    zones: &[ResolvedSecondaryZoneConfig],
    notify_tx: Option<&mpsc::Sender<Name>>,
    peer_ip: IpAddr,
    query_wire: &[u8],
    resp_buf: &mut [u8],
) -> Option<usize> {
    if query_wire
        .get(2)
        .is_none_or(|&b| ((b >> 3) & 0x0f) != OperationCode::NOTIFY.to_u8())
    {
        return None;
    }
    let Ok(qview) = MessageView::parse(query_wire, ResourceLimits::DEFAULT) else {
        return None;
    };
    if qview.header().flags.is_response() || qview.header().flags.opcode() != OperationCode::NOTIFY
    {
        return None;
    }
    let Ok((_, origin, class)) = parse_notify(query_wire, ResourceLimits::DEFAULT) else {
        return encode_notify_refused(&qview, resp_buf).ok();
    };
    if class != RecordClass::IN {
        return encode_notify_refused(&qview, resp_buf).ok();
    }
    let Some(zone_cfg) = zones.iter().find(|z| z.origin == origin) else {
        return encode_notify_refused(&qview, resp_buf).ok();
    };
    if !zone_cfg.primaries.iter().any(|p| p.ip() == peer_ip) {
        return encode_notify_refused(&qview, resp_buf).ok();
    }
    if zone_cfg.tsig_key_name.is_some() {
        let Ok(Some(tsig_key)) = parse_tsig_key(zone_cfg) else {
            return encode_notify_refused(&qview, resp_buf).ok();
        };
        if verify_message(query_wire, &tsig_key, current_epoch_secs(), None).is_err() {
            return encode_notify_refused(&qview, resp_buf).ok();
        }
    }
    if let Some(tx) = notify_tx {
        let _ = tx.try_send(origin);
    }
    build_notify_ack(&qview, resp_buf).ok()
}

fn encode_notify_refused(
    query_view: &MessageView<'_>,
    out_buf: &mut [u8],
) -> Result<usize, dnsr_proto::EncodeError> {
    let header = query_view.header();
    let mut flags = HeaderFlags::response_from(header.flags, ResponseCode::REFUSED);
    flags.set_opcode(OperationCode::NOTIFY);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    let mut builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        header.id,
        flags,
        false,
    )?;
    if header.qdcount == 1
        && let Some(qref) = query_view.questions().next()
    {
        builder.push_question(&qref.to_owned_question())?;
    }
    builder.finish()
}

struct TrackedSecondary {
    cfg: ResolvedSecondaryZoneConfig,
    state: SecondaryState,
    tsig_key: Option<TsigKey>,
    tsig_missing_secret: bool,
    last_refresh_secs: Option<u64>,
    next_gen_id: u64,
}

/// Spawns the background secondary replication loop and resumes any persisted zones from disk
/// before returning so callers immediately serve the last valid serial even if primaries are down.
#[must_use]
pub fn spawn_secondary_scheduler(
    ctx: SecondaryContext,
    mut shutdown_rx: watch::Receiver<bool>,
) -> SecondaryRuntimeHandle {
    let (notify_tx, mut notify_rx) = mpsc::channel::<Name>(NOTIFY_CHANNEL_CAP);
    let now = current_epoch_secs();
    let mut tracked: Vec<TrackedSecondary> = Vec::with_capacity(ctx.zones.len());

    for cfg in ctx.zones.iter() {
        let (tsig_key, tsig_missing_secret) = match cfg.tsig_key_name {
            Some(_) if cfg.tsig_secret_b64.is_none() => (None, true),
            Some(_) => match parse_tsig_key(cfg) {
                Ok(k) => (k, false),
                Err(_) => (None, true),
            },
            None => (None, false),
        };
        let mut entry = TrackedSecondary {
            cfg: cfg.clone(),
            state: SecondaryState::new_uninitialized(),
            tsig_key,
            tsig_missing_secret,
            last_refresh_secs: None,
            next_gen_id: 1,
        };
        let path = zone_file_path(&entry.cfg);
        if path.exists()
            && let Ok(snap) = load_persisted_zone(&path, &entry.cfg.origin, now)
        {
            if let Some(soa) = extract_soa_from_snapshot(&snap) {
                entry.state.record_success(&soa, now);
                entry.last_refresh_secs = Some(now);
            }
            entry.next_gen_id = snap.generation().id.saturating_add(1);
            if let Err(err) = publish_secondary_snapshot(&ctx, &entry.cfg, snap, now) {
                let _ = ctx.events.push(OperationalEvent {
                    timestamp_epoch_secs: now,
                    level: EventLevel::Error,
                    category: "secondary",
                    message: format!(
                        "failed to publish persisted secondary zone `{}`: {err}",
                        entry.cfg.origin
                    ),
                });
            }
        }
        tracked.push(entry);
    }

    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(POLL_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let now = current_epoch_secs();
            for entry in &mut tracked {
                if *shutdown_rx.borrow() {
                    return;
                }
                let override_due = entry
                    .cfg
                    .refresh_override_secs
                    .is_some_and(|secs| match entry.last_refresh_secs {
                        None => true,
                        Some(last) => now.saturating_sub(last) >= u64::from(secs),
                    });
                let due = override_due
                    || matches!(entry.state.next_action(now), SecondaryAction::CheckSoa);
                if !due {
                    continue;
                }
                if entry.tsig_missing_secret {
                    let _ = ctx.events.push(OperationalEvent {
                        timestamp_epoch_secs: now,
                        level: EventLevel::Warn,
                        category: "secondary",
                        message: format!(
                            "skipping live AXFR for `{}`: TSIG secret unavailable",
                            entry.cfg.origin
                        ),
                    });
                    entry.state.record_failure(now);
                    entry.last_refresh_secs = Some(now);
                    continue;
                }
                let mut fetch_shutdown = shutdown_rx.clone();
                tokio::select! {
                    biased;
                    changed = fetch_shutdown.changed() => {
                        if changed.is_err() || *fetch_shutdown.borrow() {
                            return;
                        }
                    }
                    () = refresh_one_zone(&ctx, entry, now) => {}
                }
            }

            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_origin = notify_rx.recv() => {
                    if let Some(origin) = maybe_origin {
                        for entry in &mut tracked {
                            if entry.cfg.origin == origin {
                                entry.state.on_notify();
                                entry.last_refresh_secs = None;
                            }
                        }
                    }
                }
                _ = ticker.tick() => {}
            }
        }
    });

    SecondaryRuntimeHandle { notify_tx, task }
}

async fn refresh_one_zone(ctx: &SecondaryContext, entry: &mut TrackedSecondary, now: u64) {
    let tsig_param = entry.tsig_key.as_ref().map(|k| (k, 300u16));
    let mut last_err: Option<String> = None;

    for &primary in &entry.cfg.primaries {
        match axfr_fetch(
            primary,
            &entry.cfg.origin,
            RecordClass::IN,
            DEFAULT_AXFR_TIMEOUT,
            AxfrLimits::default(),
            entry.next_gen_id,
            now,
            tsig_param,
        )
        .await
        {
            Ok(snap) => {
                let soa_opt = extract_soa_from_snapshot(&snap);
                let new_serial = soa_opt.as_ref().map(|s| s.serial);
                let unchanged = entry.state.current_serial().is_some()
                    && entry.state.current_serial() == new_serial;
                if !unchanged {
                    if let Err(err) =
                        publish_secondary_snapshot(ctx, &entry.cfg, Arc::clone(&snap), now)
                    {
                        last_err = Some(err.to_string());
                        continue;
                    }
                    let path = zone_file_path(&entry.cfg);
                    if let Err(err) = write_snapshot_zone_atomic(&path, &snap) {
                        let _ = ctx.events.push(OperationalEvent {
                            timestamp_epoch_secs: now,
                            level: EventLevel::Error,
                            category: "secondary",
                            message: format!(
                                "failed to persist secondary zone `{}`: {err}",
                                entry.cfg.origin
                            ),
                        });
                    }
                    entry.next_gen_id = entry.next_gen_id.saturating_add(1);
                }
                if let Some(soa) = soa_opt {
                    entry.state.record_success(&soa, now);
                }
                entry.last_refresh_secs = Some(now);
                ctx.metrics.record_zone_reload(true);
                return;
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }
    }

    entry.state.record_failure(now);
    entry.last_refresh_secs = Some(now);
    ctx.metrics.record_zone_reload(false);
    if let Some(err) = last_err {
        let _ = ctx.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Error,
            category: "secondary",
            message: format!("secondary AXFR failed for `{}`: {err}", entry.cfg.origin),
        });
    }
}

/// Applies every replicated secondary snapshot in `snapshots` onto `base_router` and `base_gens`.
///
/// Fails if any snapshot targets a view name not present in `base_router` (or omits the view name
/// when named views exist without a default view).
pub(crate) fn apply_secondary_snapshots(
    base_router: &ViewRouter,
    base_gens: &ZoneGenMap,
    cfg: &ResolvedConfig,
    snapshots: &SecondarySnapshotMap,
) -> Result<(ViewRouter, ZoneGenMap), ServerError> {
    let mut router = ViewRouter::new(
        base_router.views().to_vec(),
        base_router.default_view().cloned(),
    );
    let mut gens = base_gens.clone();
    for ((target_view, origin), snap) in snapshots {
        let (next_router, view_name_key) = apply_one_secondary_snapshot(
            &router,
            cfg,
            target_view.as_deref(),
            origin,
            Arc::clone(snap),
        )?;
        router = next_router;
        gens.insert(
            (view_name_key, origin.clone(), RecordClass::IN),
            snap.generation(),
        );
    }
    Ok((router, gens))
}

pub(crate) fn apply_one_secondary_snapshot(
    base_router: &ViewRouter,
    cfg: &ResolvedConfig,
    target_name: Option<&str>,
    origin: &Name,
    snap: Arc<ZoneSnapshot>,
) -> Result<(ViewRouter, String), ServerError> {
    let mut named_views: Vec<DnsView> = Vec::with_capacity(base_router.views().len());
    let mut updated_any = false;

    for view in base_router.views() {
        let matches = target_name.is_some_and(|name| view.name() == name);
        if matches {
            let catalog =
                rebuild_catalog_with_snapshot(view.engine().catalog(), Arc::clone(&snap))?;
            let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
                .with_identity(ChaosIdentity {
                    version: cfg.identity.chaos_version.clone(),
                    hostname: cfg.identity.chaos_hostname.clone(),
                });
            updated_any = true;
            named_views.push(DnsView::new(
                view.name().to_owned(),
                view.match_clients().to_vec(),
                engine,
            ));
        } else {
            named_views.push(view.clone());
        }
    }

    let mut default_view = match base_router.default_view() {
        Some(dv) => {
            if !updated_any && (target_name.is_none() || target_name == Some(dv.name())) {
                let catalog =
                    rebuild_catalog_with_snapshot(dv.engine().catalog(), Arc::clone(&snap))?;
                let engine =
                    AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
                        .with_identity(ChaosIdentity {
                            version: cfg.identity.chaos_version.clone(),
                            hostname: cfg.identity.chaos_hostname.clone(),
                        });
                updated_any = true;
                Some(DnsView::new(
                    dv.name().to_owned(),
                    dv.match_clients().to_vec(),
                    engine,
                ))
            } else {
                Some(dv.clone())
            }
        }
        None => None,
    };

    if !updated_any && named_views.is_empty() && default_view.is_none() && target_name.is_none() {
        let catalog = ZoneCatalog::new();
        let _ = catalog.insert_or_publish(Arc::clone(&snap));
        let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
            .with_identity(ChaosIdentity {
                version: cfg.identity.chaos_version.clone(),
                hostname: cfg.identity.chaos_hostname.clone(),
            });
        default_view = Some(DnsView::new("default", Vec::new(), engine));
        updated_any = true;
    }

    if !updated_any {
        let view_desc = target_name.unwrap_or("<default>");
        return Err(ServerError::ConfigValidation(format!(
            "secondary_zones `{origin}` matched no view `{view_desc}`"
        )));
    }

    let view_name_key = target_name
        .map(str::to_owned)
        .or_else(|| default_view.as_ref().map(|dv| dv.name().to_owned()))
        .unwrap_or_else(|| String::from("default"));

    Ok((ViewRouter::new(named_views, default_view), view_name_key))
}

fn publish_secondary_snapshot(
    ctx: &SecondaryContext,
    zone_cfg: &ResolvedSecondaryZoneConfig,
    snap: Arc<ZoneSnapshot>,
    now: u64,
) -> Result<(), ServerError> {
    let _publish_guard = ctx
        .publish_lock
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let current = Arc::clone(&ctx.snapshot.read().unwrap_or_else(|err| err.into_inner()));

    let (next_router, view_name_key) = apply_one_secondary_snapshot(
        &current.router,
        &current.config,
        zone_cfg.view.as_deref(),
        &zone_cfg.origin,
        Arc::clone(&snap),
    )?;
    let next_router = Arc::new(next_router);

    let (pipeline, next_caches) = if current.pipeline.is_some() {
        build_pipeline(
            &current.config,
            Arc::clone(&next_router),
            current.compiled_profiles.to_vec(),
            Arc::clone(&ctx.decision_log),
            &current.resolver_caches,
        )?
    } else {
        (None, current.resolver_caches.clone())
    };

    let mut next_gens = current.zone_generations.as_ref().clone();
    next_gens.insert(
        (view_name_key, zone_cfg.origin.clone(), RecordClass::IN),
        snap.generation(),
    );
    let zone_count = next_gens.len();

    let mut next_secondary = current.secondary_snapshots.as_ref().clone();
    next_secondary.insert((zone_cfg.view.clone(), zone_cfg.origin.clone()), snap);

    let next_pub_rev = current.publication_revision.saturating_add(1);
    let next_snapshot = Arc::new(ServingSnapshot {
        revision: next_pub_rev,
        publication_revision: next_pub_rev,
        content_revision: current.content_revision,
        published_at_epoch_secs: now,
        config: Arc::clone(&current.config),
        router: next_router,
        zone_generations: Arc::new(next_gens),
        zone_states: Arc::clone(&current.zone_states),
        pipeline,
        resolver_caches: next_caches,
        secondary_snapshots: Arc::new(next_secondary),
        compiled_profiles: Arc::clone(&current.compiled_profiles),
        inlined_zones: Arc::clone(&current.inlined_zones),
        inlined_rpz: Arc::clone(&current.inlined_rpz),
    });
    {
        let mut guard = ctx.snapshot.write().unwrap_or_else(|err| err.into_inner());
        *guard = next_snapshot;
    }
    ctx.snapshot_epoch.fetch_add(1, Ordering::Release);
    ctx.metrics
        .set_active_zones(u64::try_from(zone_count).unwrap_or(u64::MAX));
    Ok(())
}

fn rebuild_catalog_with_snapshot(
    existing: &ZoneCatalog,
    replacement: Arc<ZoneSnapshot>,
) -> Result<ZoneCatalog, ServerError> {
    let next = ZoneCatalog::new();
    let target_origin = replacement.origin().clone();
    let target_class = replacement.class();
    for origin in existing.origins() {
        if origin == target_origin
            && existing
                .get_exact_for_class(&origin, target_class)
                .is_some()
        {
            continue;
        }
        if let Some(snap) = existing.get_exact(&origin) {
            next.insert_or_publish(snap)
                .map_err(|err| ServerError::ZoneLoad {
                    path: PathBuf::from("<secondary>"),
                    message: err.to_string(),
                })?;
        }
    }
    next.insert_or_publish(replacement)
        .map_err(|err| ServerError::ZoneLoad {
            path: PathBuf::from("<secondary>"),
            message: err.to_string(),
        })?;
    Ok(next)
}

fn extract_soa_from_snapshot(snap: &ZoneSnapshot) -> Option<Soa> {
    let rrset = snap.lookup_exact_borrowed(snap.origin().as_name_ref(), RecordType::SOA)?;
    rrset.rdata().iter().find_map(|rd| match rd {
        RData::SOA(soa) => Some(soa.clone()),
        _ => None,
    })
}

fn load_persisted_zone(
    path: &Path,
    origin: &Name,
    now: u64,
) -> Result<Arc<ZoneSnapshot>, ServerError> {
    let text = std::fs::read_to_string(path).map_err(|err| ServerError::ZoneLoad {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    let doc = parse_zone(&text, origin, RecordClass::IN, ZoneLimits::DEFAULT).map_err(|err| {
        ServerError::ZoneLoad {
            path: path.to_path_buf(),
            message: err.to_string(),
        }
    })?;
    let serial = doc
        .records()
        .iter()
        .find_map(|rr| match &rr.rdata {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        })
        .unwrap_or(dnsr_proto::Serial::new(1));
    compile_snapshot(
        &doc,
        ZoneGeneration::new(1, serial, now),
        ZoneLimits::DEFAULT,
    )
    .map_err(|err| ServerError::ZoneLoad {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

fn write_snapshot_zone_atomic(path: &Path, snap: &ZoneSnapshot) -> Result<(), ServerError> {
    let mut doc = ZoneDocument::new(snap.origin().clone(), snap.class(), ZoneLimits::DEFAULT);
    for node in snap.nodes() {
        for rrset in &node.rrsets {
            for rr in rrset.to_records() {
                doc.push_record(rr).map_err(|err| ServerError::ZoneLoad {
                    path: path.to_path_buf(),
                    message: err.to_string(),
                })?;
            }
        }
    }
    let body = format_zone(&doc).map_err(|err| ServerError::ZoneLoad {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zone.zone");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ServerError::Io(err));
    }
    Ok(())
}

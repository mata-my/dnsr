//! Automated secondary zone replication scheduler (`NOTIFY` + SOA timers + atomic persistence).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AxfrLimits, ChaosIdentity, DnsView, IxfrOutcome,
    IxfrProgress, IxfrReceiver, SecondaryAction, SecondaryState, ViewRouter, axfr_fetch,
    build_notify_ack, parse_notify,
};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message, verify_message};
use dnsr_net::{TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len};
use dnsr_observe::{BoundedEventQueue, EventLevel, MetricsRegistry, OperationalEvent};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OperationCode, OptRecord, Question, RData,
    RDataRef, RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Soa, Ttl,
    WireWriter,
};
use dnsr_service::DecisionLog;
use dnsr_zone::{
    ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    decode_base64, format_zone, parse_zone,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{ResolvedConfig, ResolvedSecondaryZoneConfig, ZoneGenMap, current_epoch_secs};
use crate::error::ServerError;
use crate::publish::PublicationCoordinator;
use crate::recovery::write_text_atomic_durable;
use crate::runtime::{ServingSnapshot, build_pipeline};

/// Map of active replicated secondary zone snapshots keyed by `(optional view name, origin)`.
pub(crate) type SecondarySnapshotMap = BTreeMap<(Option<String>, Name), Arc<ZoneSnapshot>>;
/// Set of configured secondary zones currently expired and returning `SERVFAIL` until recovered.
pub(crate) type ExpiredSecondarySet = BTreeSet<(Option<String>, Name)>;

/// Durable sidecar metadata tracking a secondary zone's real last refresh timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondaryZoneMeta {
    /// Unix epoch timestamp (seconds) of the last successful SOA confirmation or zone transfer.
    pub last_refresh_unix_secs: u64,
    /// Last confirmed SOA serial number.
    pub soa_serial: u32,
    /// Last confirmed SOA expire interval in seconds.
    pub soa_expire: u32,
}

const DEFAULT_AXFR_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_TICK: Duration = Duration::from_millis(200);
const NOTIFY_CHANNEL_CAP: usize = 64;
const MIN_NOTIFY_INTERVAL_SECS: u64 = 5;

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
    pub(crate) publisher: Arc<PublicationCoordinator>,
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

/// Resolves the durable refresh metadata sidecar path (`<zone_path>.meta.toml`) for `cfg`.
#[must_use]
pub fn zone_meta_path(cfg: &ResolvedSecondaryZoneConfig) -> PathBuf {
    let mut path = zone_file_path(cfg).into_os_string();
    path.push(".meta.toml");
    PathBuf::from(path)
}

/// Checks whether `query_wire` targets a configured secondary zone that has expired.
///
/// Fast-paths immediately when `expired_secondary_zones` is empty so normal queries pay zero cost.
pub(crate) fn maybe_build_expired_secondary_servfail(
    snap: &ServingSnapshot,
    peer_ip: IpAddr,
    query_wire: &[u8],
    resp_buf: &mut [u8],
) -> Option<usize> {
    if snap.expired_secondary_zones.is_empty() {
        return None;
    }
    let view = MessageView::parse(query_wire, ResourceLimits::DEFAULT).ok()?;
    let q = view.questions().next()?;
    let qname = q.qname().to_owned_name();
    let matched_view_name = snap.router.select(peer_ip).map(DnsView::name);
    let default_view_name = snap.router.default_view().map(DnsView::name);

    let is_expired = snap.expired_secondary_zones.iter().any(|(v_opt, origin)| {
        let view_match = match v_opt.as_deref() {
            Some(v) => matched_view_name == Some(v),
            None => matched_view_name.is_none() || matched_view_name == default_view_name,
        };
        view_match && qname.is_subdomain_of(origin)
    });
    if !is_expired {
        return None;
    }

    let mut flags = HeaderFlags::response_from(view.header().flags, ResponseCode::SERVFAIL);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    let mut builder = MessageBuilder::new(
        WireWriter::new(resp_buf, ResourceLimits::DEFAULT),
        view.header().id,
        flags,
        false,
    )
    .ok()?;
    builder.push_question(&q.to_owned_question()).ok()?;
    if let Some(opt) = view.edns() {
        let echo_opt = OptRecord::new(opt.udp_payload_size()).with_dnssec_ok(opt.dnssec_ok());
        let _ = builder.set_edns(&echo_opt);
    }
    builder.finish().ok()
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

/// Lifecycle state governing secondary zone expiration withdrawal and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondaryExpirationState {
    /// Secondary zone is live and within its SOA expire window.
    Active,
    /// SOA expire deadline has elapsed; withdrawal has not yet been attempted.
    ExpirationDetected,
    /// Withdrawal publication is pending or retrying after an earlier error.
    WithdrawalPending,
    /// Expired zone has been withdrawn from live serving and returns `SERVFAIL`.
    Withdrawn,
    /// Fresh zone snapshot fetched while withdrawn; persistence and publication are pending.
    RecoveryPending,
}

struct TrackedSecondary {
    cfg: ResolvedSecondaryZoneConfig,
    state: SecondaryState,
    tsig_key: Option<TsigKey>,
    tsig_missing_secret: bool,
    last_refresh_secs: Option<u64>,
    last_attempt_secs: Option<u64>,
    last_notify_wakeup_secs: Option<u64>,
    last_snapshot: Option<Arc<ZoneSnapshot>>,
    soa_retry: u32,
    expiration_state: SecondaryExpirationState,
    withdrawal_failures: u64,
    next_gen_id: u64,
}

fn step_expiration_withdrawal<F>(
    entry: &mut TrackedSecondary,
    events: &BoundedEventQueue,
    now: u64,
    withdraw_fn: F,
) -> bool
where
    F: FnOnce() -> Result<(), ServerError>,
{
    if entry.expiration_state == SecondaryExpirationState::Active {
        entry.expiration_state = SecondaryExpirationState::ExpirationDetected;
    }
    if entry.expiration_state == SecondaryExpirationState::ExpirationDetected {
        entry.expiration_state = SecondaryExpirationState::WithdrawalPending;
    }
    if entry.expiration_state != SecondaryExpirationState::WithdrawalPending {
        return false;
    }
    match withdraw_fn() {
        Ok(()) => {
            entry.expiration_state = SecondaryExpirationState::Withdrawn;
            entry.last_snapshot = None;
            true
        }
        Err(err) => {
            entry.withdrawal_failures = entry.withdrawal_failures.saturating_add(1);
            let _ = events.push(OperationalEvent {
                timestamp_epoch_secs: now,
                level: EventLevel::Error,
                category: "secondary",
                message: format!(
                    "failed to withdraw expired secondary zone `{}` (attempt {}): {err}",
                    entry.cfg.origin, entry.withdrawal_failures
                ),
            });
            false
        }
    }
}

/// Spawns the background secondary replication loop and resumes any persisted zones from disk
/// using their durable refresh metadata timestamp so expired zones never serve stale data.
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
            last_attempt_secs: None,
            last_notify_wakeup_secs: None,
            last_snapshot: None,
            soa_retry: 1,
            expiration_state: SecondaryExpirationState::Active,
            withdrawal_failures: 0,
            next_gen_id: 1,
        };
        let path = zone_file_path(&entry.cfg);
        if path.exists()
            && let Ok(snap) = load_persisted_zone(&path, &entry.cfg.origin, now)
        {
            if let Some(soa) = extract_soa_from_snapshot(&snap) {
                let restored_last = if let Some(meta) = load_zone_meta(&entry.cfg) {
                    meta.last_refresh_unix_secs
                } else {
                    std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map_or_else(
                            || now.saturating_sub(u64::from(soa.refresh)),
                            |d| d.as_secs(),
                        )
                };
                entry.state.record_success(&soa, restored_last);
                entry.last_refresh_secs = Some(restored_last);
                entry.soa_retry = soa.retry.max(1);
            }
            entry.next_gen_id = snap.generation().id.saturating_add(1);

            if matches!(entry.state.next_action(now), SecondaryAction::Expired) {
                entry.last_attempt_secs = None;
                let cfg = entry.cfg.clone();
                let _ = step_expiration_withdrawal(&mut entry, &ctx.events, now, || {
                    withdraw_secondary_snapshot(&ctx, &cfg, now)
                });
            } else if let Err(err) =
                publish_secondary_snapshot(&ctx, &entry.cfg, Arc::clone(&snap), now)
            {
                let _ = ctx.events.push(OperationalEvent {
                    timestamp_epoch_secs: now,
                    level: EventLevel::Error,
                    category: "secondary",
                    message: format!(
                        "failed to publish persisted secondary zone `{}`: {err}",
                        entry.cfg.origin
                    ),
                });
            } else {
                entry.last_snapshot = Some(snap);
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
                let action = entry.state.next_action(now);
                if (matches!(action, SecondaryAction::Expired)
                    || entry.expiration_state == SecondaryExpirationState::WithdrawalPending)
                    && !matches!(
                        entry.expiration_state,
                        SecondaryExpirationState::Withdrawn
                            | SecondaryExpirationState::RecoveryPending
                    )
                {
                    let cfg = entry.cfg.clone();
                    let _ = step_expiration_withdrawal(entry, &ctx.events, now, || {
                        withdraw_secondary_snapshot(&ctx, &cfg, now)
                    });
                }

                let due = if matches!(
                    entry.expiration_state,
                    SecondaryExpirationState::Withdrawn
                        | SecondaryExpirationState::WithdrawalPending
                ) {
                    let retry_secs = entry
                        .cfg
                        .refresh_override_secs
                        .unwrap_or(entry.soa_retry)
                        .max(1);
                    match entry.last_attempt_secs {
                        None => true,
                        Some(last) => now.saturating_sub(last) >= u64::from(retry_secs),
                    }
                } else {
                    let override_due = entry.cfg.refresh_override_secs.is_some_and(|secs| {
                        match entry.last_attempt_secs {
                            None => true,
                            Some(last) => now.saturating_sub(last) >= u64::from(secs),
                        }
                    });
                    override_due || matches!(action, SecondaryAction::CheckSoa)
                };
                if !due {
                    continue;
                }
                if entry.tsig_missing_secret {
                    let _ = ctx.events.push(OperationalEvent {
                        timestamp_epoch_secs: now,
                        level: EventLevel::Warn,
                        category: "secondary",
                        message: format!(
                            "skipping live transfer for `{}`: TSIG secret unavailable",
                            entry.cfg.origin
                        ),
                    });
                    entry.state.record_failure(now);
                    entry.last_attempt_secs = Some(now);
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
                        let now_notify = current_epoch_secs();
                        for entry in &mut tracked {
                            if entry.cfg.origin == origin {
                                let min_interval = entry
                                    .cfg
                                    .refresh_override_secs
                                    .map_or(MIN_NOTIFY_INTERVAL_SECS, |r| {
                                        u64::from(r).min(MIN_NOTIFY_INTERVAL_SECS)
                                    });
                                let throttled = entry.last_notify_wakeup_secs.is_some_and(|prev| {
                                    now_notify.saturating_sub(prev) < min_interval
                                });
                                if !throttled {
                                    entry.last_notify_wakeup_secs = Some(now_notify);
                                    entry.state.on_notify();
                                    entry.last_attempt_secs = None;
                                }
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

enum IxfrFetchResult {
    UpToDate,
    Updated(Arc<ZoneSnapshot>),
}

async fn query_primary_soa(
    primary: SocketAddr,
    origin: &Name,
    tsig: Option<(&TsigKey, u16)>,
    timeout: Duration,
    now: u64,
) -> Result<Option<Soa>, String> {
    let mut query_buf = [0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut query_buf, ResourceLimits::DEFAULT),
        0x534F,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|err| err.to_string())?;
    qb.push_question(&Question::new(
        origin.clone(),
        RecordType::SOA,
        RecordClass::IN,
    ))
    .map_err(|err| err.to_string())?;
    let qlen = qb.finish().map_err(|err| err.to_string())?;
    let qslice = query_buf.get(..qlen).ok_or("SOA query slice error")?;

    let (wire_query, req_mac) = if let Some((key, fudge)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, mac) = sign_message(qslice, key, now, fudge, None, &mut signed)
            .map_err(|err| err.to_string())?;
        signed.truncate(slen);
        (signed, Some(mac))
    } else {
        (qslice.to_vec(), None)
    };

    let limits = TransportLimits::DEFAULT;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(primary))
        .await
        .map_err(|_| String::from("SOA connect timeout"))?
        .map_err(|err| err.to_string())?;
    let mut frame_buf = vec![0u8; TCP_LEN_PREFIX_BYTES.saturating_add(wire_query.len())];
    let flen =
        encode_tcp_frame(&wire_query, &mut frame_buf, &limits).map_err(|err| err.to_string())?;
    let out = frame_buf.get(..flen).ok_or("SOA frame slice error")?;
    tokio::time::timeout(timeout, stream.write_all(out))
        .await
        .map_err(|_| String::from("SOA write timeout"))?
        .map_err(|err| err.to_string())?;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| String::from("SOA flush timeout"))?
        .map_err(|err| err.to_string())?;

    let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| String::from("SOA read len timeout"))?
        .map_err(|err| err.to_string())?;
    let resp_len = read_tcp_frame_len(len_buf, &limits).map_err(|err| err.to_string())?;
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| String::from("SOA read body timeout"))?
        .map_err(|err| err.to_string())?;

    if let Some((key, _)) = tsig {
        let _ = verify_message(&resp, key, now, req_mac.as_deref())
            .map_err(|err| format!("SOA TSIG verify failed: {err}"))?;
    }
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).map_err(|err| err.to_string())?;
    if view.header().flags.rcode() != ResponseCode::NOERROR {
        return Err(format!(
            "SOA query returned {:?}",
            view.header().flags.rcode()
        ));
    }
    for rr in view.answers() {
        if rr.rtype() == RecordType::SOA
            && let RDataRef::SOA(soa_ref) = rr.rdata()
        {
            return Ok(Some(soa_ref.to_owned_soa()));
        }
    }
    Ok(None)
}

async fn ixfr_fetch(
    primary: SocketAddr,
    base_snap: Arc<ZoneSnapshot>,
    timeout: Duration,
    limits: AxfrLimits,
    next_gen_id: u64,
    now: u64,
    tsig: Option<(&TsigKey, u16)>,
) -> Result<IxfrFetchResult, String> {
    let origin = base_snap.origin().clone();
    let base_soa = extract_soa_from_snapshot(&base_snap)
        .ok_or_else(|| String::from("missing local apex SOA for IXFR"))?;
    let mut query_buf = vec![0u8; 1024];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut query_buf, ResourceLimits::DEFAULT),
        0x4958,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|err| err.to_string())?;
    qb.push_question(&Question::new(
        origin.clone(),
        RecordType::IXFR,
        RecordClass::IN,
    ))
    .map_err(|err| err.to_string())?;
    let soa_rr = ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(0),
        RData::SOA(base_soa),
    );
    if !qb
        .try_push_authority(&soa_rr)
        .map_err(|err| err.to_string())?
    {
        return Err(String::from("IXFR query authority SOA did not fit"));
    }
    let qlen = qb.finish().map_err(|err| err.to_string())?;
    let qslice = query_buf.get(..qlen).ok_or("IXFR query slice error")?;

    let (wire_query, req_mac) = if let Some((key, fudge)) = tsig {
        let mut signed = vec![0u8; 2048];
        let (slen, mac) = sign_message(qslice, key, now, fudge, None, &mut signed)
            .map_err(|err| err.to_string())?;
        signed.truncate(slen);
        (signed, Some(mac))
    } else {
        (qslice.to_vec(), None)
    };

    let tlimits = TransportLimits::DEFAULT;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(primary))
        .await
        .map_err(|_| String::from("IXFR connect timeout"))?
        .map_err(|err| err.to_string())?;
    let mut frame_buf = vec![0u8; TCP_LEN_PREFIX_BYTES.saturating_add(wire_query.len())];
    let flen =
        encode_tcp_frame(&wire_query, &mut frame_buf, &tlimits).map_err(|err| err.to_string())?;
    let out = frame_buf.get(..flen).ok_or("IXFR frame slice error")?;
    tokio::time::timeout(timeout, stream.write_all(out))
        .await
        .map_err(|_| String::from("IXFR write timeout"))?
        .map_err(|err| err.to_string())?;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| String::from("IXFR flush timeout"))?
        .map_err(|err| err.to_string())?;

    let rx_tsig = tsig.map(|(k, _)| (k.clone(), req_mac, now));
    let mut receiver = IxfrReceiver::new(base_snap, limits, rx_tsig);
    let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];

    loop {
        tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| String::from("IXFR read len timeout"))?
            .map_err(|err| err.to_string())?;
        let rlen = read_tcp_frame_len(len_buf, &tlimits).map_err(|err| err.to_string())?;
        let mut msg = vec![0u8; rlen];
        tokio::time::timeout(timeout, stream.read_exact(&mut msg))
            .await
            .map_err(|_| String::from("IXFR read body timeout"))?
            .map_err(|err| err.to_string())?;

        match receiver.push_message(&msg).map_err(|err| err.to_string())? {
            IxfrProgress::InProgress => {}
            IxfrProgress::Complete(IxfrOutcome::UpToDate) => {
                return Ok(IxfrFetchResult::UpToDate);
            }
            IxfrProgress::Complete(IxfrOutcome::Updated(doc)) => {
                let serial = doc
                    .records()
                    .iter()
                    .find_map(|rr| match &rr.rdata {
                        RData::SOA(soa) if rr.name == origin => Some(soa.serial),
                        _ => None,
                    })
                    .ok_or_else(|| String::from("IXFR updated zone missing apex SOA"))?;
                let snap = compile_snapshot(
                    &doc,
                    ZoneGeneration::new(next_gen_id, serial, now),
                    limits.zone_limits,
                )
                .map_err(|err| err.to_string())?;
                return Ok(IxfrFetchResult::Updated(snap));
            }
        }
    }
}

async fn refresh_one_zone(ctx: &SecondaryContext, entry: &mut TrackedSecondary, now: u64) {
    let tsig_key_owned = entry.tsig_key.clone();
    let tsig_param = tsig_key_owned.as_ref().map(|k| (k, 300u16));
    let mut last_err: Option<String> = None;

    let primaries = entry.cfg.primaries.clone();
    for primary in primaries {
        // Step 1: SOA-first serial check (RFC 1034 / RFC 1982).
        match query_primary_soa(
            primary,
            &entry.cfg.origin,
            tsig_param,
            DEFAULT_AXFR_TIMEOUT,
            now,
        )
        .await
        {
            Ok(Some(primary_soa)) => {
                if entry.expiration_state == SecondaryExpirationState::Active
                    && entry.last_snapshot.is_some()
                    && let Some(local_serial) = entry.state.current_serial()
                {
                    match primary_soa.serial.rfc1982_cmp(local_serial) {
                        Some(Ordering::Equal) => {
                            entry.state.record_success(&primary_soa, now);
                            entry.last_refresh_secs = Some(now);
                            entry.last_attempt_secs = Some(now);
                            entry.soa_retry = primary_soa.retry.max(1);
                            if let Err(err) = write_zone_meta_atomic(&entry.cfg, &primary_soa, now)
                            {
                                let _ = ctx.events.push(OperationalEvent {
                                    timestamp_epoch_secs: now,
                                    level: EventLevel::Error,
                                    category: "secondary",
                                    message: format!(
                                        "failed to persist secondary meta `{}`: {err}",
                                        entry.cfg.origin
                                    ),
                                });
                            }
                            return;
                        }
                        Some(Ordering::Less) | None => {
                            let msg = format!(
                                "ignoring older/ambiguous primary SOA serial {} (local {}) for `{}`",
                                primary_soa.serial.to_u32(),
                                local_serial.to_u32(),
                                entry.cfg.origin
                            );
                            let _ = ctx.events.push(OperationalEvent {
                                timestamp_epoch_secs: now,
                                level: EventLevel::Warn,
                                category: "secondary",
                                message: msg.clone(),
                            });
                            last_err = Some(msg);
                            continue;
                        }
                        Some(Ordering::Greater) => {}
                    }
                }
            }
            Ok(None) => {
                last_err = Some(String::from("primary SOA answer was empty"));
                continue;
            }
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        }

        // Step 2: Try RFC 1995 IXFR first when a live non-expired snapshot exists.
        if entry.expiration_state == SecondaryExpirationState::Active
            && let Some(base_snap) = entry.last_snapshot.clone()
        {
            match ixfr_fetch(
                primary,
                base_snap,
                DEFAULT_AXFR_TIMEOUT,
                AxfrLimits::default(),
                entry.next_gen_id,
                now,
                tsig_param,
            )
            .await
            {
                Ok(IxfrFetchResult::UpToDate) => {
                    if let Some(local_snap) = entry.last_snapshot.as_ref()
                        && let Some(soa) = extract_soa_from_snapshot(local_snap)
                    {
                        entry.state.record_success(&soa, now);
                        let _ = write_zone_meta_atomic(&entry.cfg, &soa, now);
                    }
                    entry.last_refresh_secs = Some(now);
                    entry.last_attempt_secs = Some(now);
                    return;
                }
                Ok(IxfrFetchResult::Updated(snap)) => {
                    let Some(soa) = extract_soa_from_snapshot(&snap) else {
                        last_err = Some(String::from("IXFR snapshot missing apex SOA"));
                        continue;
                    };
                    if persist_and_publish_secondary(ctx, entry, snap, soa, now, &mut last_err) {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    // Fall back cleanly to full AXFR below.
                }
            }
        }

        // Step 3: Fallback RFC 5936 AXFR.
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
                let Some(soa) = extract_soa_from_snapshot(&snap) else {
                    last_err = Some(String::from("AXFR snapshot missing apex SOA"));
                    continue;
                };
                if persist_and_publish_secondary(ctx, entry, snap, soa, now, &mut last_err) {
                    return;
                }
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }
    }

    entry.state.record_failure(now);
    entry.last_attempt_secs = Some(now);
    ctx.metrics.record_zone_reload(false);
    if let Some(err) = last_err {
        let _ = ctx.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Error,
            category: "secondary",
            message: format!("secondary refresh failed for `{}`: {err}", entry.cfg.origin),
        });
    }
}

fn persist_and_publish_secondary(
    ctx: &SecondaryContext,
    entry: &mut TrackedSecondary,
    snap: Arc<ZoneSnapshot>,
    soa: Soa,
    now: u64,
    last_err: &mut Option<String>,
) -> bool {
    if entry.expiration_state == SecondaryExpirationState::Active
        && entry.last_snapshot.is_some()
        && let Some(local_serial) = entry.state.current_serial()
        && soa.serial.rfc1982_cmp(local_serial) != Some(Ordering::Greater)
    {
        let msg = format!(
            "rejected regressed/ambiguous transferred SOA serial {} (local {}) for `{}`",
            soa.serial.to_u32(),
            local_serial.to_u32(),
            entry.cfg.origin
        );
        let _ = ctx.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Warn,
            category: "secondary",
            message: msg.clone(),
        });
        *last_err = Some(msg);
        return false;
    }

    let was_withdrawn = matches!(
        entry.expiration_state,
        SecondaryExpirationState::Withdrawn | SecondaryExpirationState::RecoveryPending
    );
    if was_withdrawn {
        entry.expiration_state = SecondaryExpirationState::RecoveryPending;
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
        if was_withdrawn {
            entry.expiration_state = SecondaryExpirationState::Withdrawn;
        }
        *last_err = Some(err.to_string());
        return false;
    }
    if let Err(err) = write_zone_meta_atomic(&entry.cfg, &soa, now) {
        let _ = ctx.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Error,
            category: "secondary",
            message: format!(
                "failed to persist secondary meta `{}`: {err}",
                entry.cfg.origin
            ),
        });
        if was_withdrawn {
            entry.expiration_state = SecondaryExpirationState::Withdrawn;
        }
        *last_err = Some(err.to_string());
        return false;
    }
    if let Err(err) = publish_secondary_snapshot(ctx, &entry.cfg, Arc::clone(&snap), now) {
        if was_withdrawn {
            entry.expiration_state = SecondaryExpirationState::Withdrawn;
        }
        *last_err = Some(err.to_string());
        return false;
    }
    entry.next_gen_id = entry.next_gen_id.saturating_add(1);
    entry.state.record_success(&soa, now);
    entry.soa_retry = soa.retry.max(1);
    entry.last_refresh_secs = Some(now);
    entry.last_attempt_secs = Some(now);
    entry.expiration_state = SecondaryExpirationState::Active;
    entry.withdrawal_failures = 0;
    entry.last_snapshot = Some(snap);
    ctx.metrics.record_zone_reload(true);
    true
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
            named_views.push(DnsView::with_match(
                view.name().to_owned(),
                view.view_match().clone(),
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
                Some(DnsView::with_match(
                    dv.name().to_owned(),
                    dv.view_match().clone(),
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
    let publish_guard = ctx.publisher.lock();
    let current = ctx.publisher.active_snapshot();

    let (next_router, view_name_key) = apply_one_secondary_snapshot(
        &current.router,
        &current.config,
        zone_cfg.view.as_deref(),
        &zone_cfg.origin,
        Arc::clone(&snap),
    )?;
    let next_router = Arc::new(next_router);
    let next_env = Arc::new(current.env.with_router(Arc::clone(&next_router)));

    let (pipeline, next_caches) = if current.pipeline.is_some() {
        build_pipeline(
            &current.config,
            Arc::clone(&next_env),
            Arc::clone(&ctx.decision_log),
            &current.resolver_caches,
            current.view_metrics.clone(),
        )?
    } else {
        (None, current.resolver_caches.clone())
    };

    let mut next_gens = current.zone_generations.as_ref().clone();
    next_gens.insert(
        (view_name_key, zone_cfg.origin.clone(), RecordClass::IN),
        snap.generation(),
    );

    let serial_num = snap.generation().serial.to_u32();
    let mut next_secondary = current.secondary_snapshots.as_ref().clone();
    next_secondary.insert((zone_cfg.view.clone(), zone_cfg.origin.clone()), snap);
    let mut next_expired = current.expired_secondary_zones.as_ref().clone();
    next_expired.remove(&(zone_cfg.view.clone(), zone_cfg.origin.clone()));
    let view_metrics = current.view_metrics.clone();

    let _ = ctx.publisher.apply_change_locked(
        &publish_guard,
        current,
        crate::publish::PublicationChange::SecondaryRefresh {
            router: next_router,
            env: next_env,
            zone_generations: Arc::new(next_gens),
            secondary_snapshots: Arc::new(next_secondary),
            expired_secondary_zones: Arc::new(next_expired),
            pipeline,
            view_metrics,
            resolver_caches: next_caches,
            event_message: format!(
                "published secondary zone `{}` (serial {serial_num})",
                zone_cfg.origin
            ),
        },
        now,
    );
    Ok(())
}

fn withdraw_secondary_snapshot(
    ctx: &SecondaryContext,
    zone_cfg: &ResolvedSecondaryZoneConfig,
    now: u64,
) -> Result<(), ServerError> {
    let publish_guard = ctx.publisher.lock();
    let current = ctx.publisher.active_snapshot();

    let (next_router, view_name_key) = remove_one_secondary_snapshot(
        &current.router,
        &current.config,
        zone_cfg.view.as_deref(),
        &zone_cfg.origin,
    )?;
    let next_router = Arc::new(next_router);
    let next_env = Arc::new(current.env.with_router(Arc::clone(&next_router)));

    let (pipeline, next_caches) = if current.pipeline.is_some() {
        build_pipeline(
            &current.config,
            Arc::clone(&next_env),
            Arc::clone(&ctx.decision_log),
            &current.resolver_caches,
            current.view_metrics.clone(),
        )?
    } else {
        (None, current.resolver_caches.clone())
    };

    let mut next_gens = current.zone_generations.as_ref().clone();
    next_gens.remove(&(view_name_key, zone_cfg.origin.clone(), RecordClass::IN));

    let mut next_secondary = current.secondary_snapshots.as_ref().clone();
    next_secondary.remove(&(zone_cfg.view.clone(), zone_cfg.origin.clone()));
    let mut next_expired = current.expired_secondary_zones.as_ref().clone();
    next_expired.insert((zone_cfg.view.clone(), zone_cfg.origin.clone()));
    let view_metrics = current.view_metrics.clone();

    let _ = ctx.publisher.apply_change_locked(
        &publish_guard,
        current,
        crate::publish::PublicationChange::SecondaryExpire {
            router: next_router,
            env: next_env,
            zone_generations: Arc::new(next_gens),
            secondary_snapshots: Arc::new(next_secondary),
            expired_secondary_zones: Arc::new(next_expired),
            pipeline,
            view_metrics,
            resolver_caches: next_caches,
            event_message: format!(
                "withdrew expired secondary zone `{}` (serving SERVFAIL until recovered)",
                zone_cfg.origin
            ),
        },
        now,
    );
    Ok(())
}

fn remove_one_secondary_snapshot(
    base_router: &ViewRouter,
    cfg: &ResolvedConfig,
    target_name: Option<&str>,
    origin: &Name,
) -> Result<(ViewRouter, String), ServerError> {
    let mut named_views: Vec<DnsView> = Vec::with_capacity(base_router.views().len());
    let mut updated_any = false;
    for view in base_router.views() {
        if target_name.is_some_and(|name| view.name() == name) {
            let catalog = rebuild_catalog_without_origin(view.engine().catalog(), origin)?;
            let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
                .with_identity(ChaosIdentity {
                    version: cfg.identity.chaos_version.clone(),
                    hostname: cfg.identity.chaos_hostname.clone(),
                });
            updated_any = true;
            named_views.push(DnsView::with_match(
                view.name().to_owned(),
                view.view_match().clone(),
                engine,
            ));
        } else {
            named_views.push(view.clone());
        }
    }
    let default_view = match base_router.default_view() {
        Some(dv) => {
            if !updated_any && (target_name.is_none() || target_name == Some(dv.name())) {
                let catalog = rebuild_catalog_without_origin(dv.engine().catalog(), origin)?;
                let engine =
                    AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
                        .with_identity(ChaosIdentity {
                            version: cfg.identity.chaos_version.clone(),
                            hostname: cfg.identity.chaos_hostname.clone(),
                        });
                Some(DnsView::with_match(
                    dv.name().to_owned(),
                    dv.view_match().clone(),
                    engine,
                ))
            } else {
                Some(dv.clone())
            }
        }
        None => None,
    };
    let view_name_key = target_name
        .map(str::to_owned)
        .or_else(|| default_view.as_ref().map(|dv| dv.name().to_owned()))
        .unwrap_or_else(|| String::from("default"));
    Ok((ViewRouter::new(named_views, default_view), view_name_key))
}

fn rebuild_catalog_without_origin(
    existing: &ZoneCatalog,
    remove_origin: &Name,
) -> Result<ZoneCatalog, ServerError> {
    let next = ZoneCatalog::new();
    for origin in existing.origins() {
        if origin == *remove_origin {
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
    Ok(next)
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
    write_text_atomic_durable(path, &body).map_err(ServerError::Io)
}

fn load_zone_meta(cfg: &ResolvedSecondaryZoneConfig) -> Option<SecondaryZoneMeta> {
    let text = std::fs::read_to_string(zone_meta_path(cfg)).ok()?;
    toml::from_str(&text).ok()
}

fn write_zone_meta_atomic(
    cfg: &ResolvedSecondaryZoneConfig,
    soa: &Soa,
    last_refresh_unix_secs: u64,
) -> Result<(), ServerError> {
    let meta = SecondaryZoneMeta {
        last_refresh_unix_secs,
        soa_serial: soa.serial.to_u32(),
        soa_expire: soa.expire,
    };
    let body = toml::to_string_pretty(&meta).map_err(|err| {
        ServerError::ConfigValidation(format!("failed to serialize secondary meta: {err}"))
    })?;
    write_text_atomic_durable(&zone_meta_path(cfg), &body).map_err(ServerError::Io)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn expiration_withdrawal_retries_on_failure_and_completes_on_success() {
        let origin = Name::from_presentation("exp.example.").unwrap();
        let text = "\
$TTL 300\n\
@ IN SOA ns1.exp.example. hm.exp.example. 10 60 15 3600 60\n\
@ IN NS ns1.exp.example.\n\
ns1 IN A 127.0.0.1\n";
        let doc = parse_zone(text, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(1, dnsr_proto::Serial::new(10), 100),
            ZoneLimits::DEFAULT,
        )
        .unwrap();

        let mut entry = TrackedSecondary {
            cfg: ResolvedSecondaryZoneConfig {
                origin,
                view: None,
                primaries: Vec::new(),
                tsig_key_name: None,
                tsig_algorithm: None,
                tsig_secret_b64: None,
                storage_dir: PathBuf::from("unused"),
                refresh_override_secs: None,
            },
            state: SecondaryState::new_uninitialized(),
            tsig_key: None,
            tsig_missing_secret: false,
            last_refresh_secs: Some(100),
            last_attempt_secs: Some(100),
            last_notify_wakeup_secs: None,
            last_snapshot: Some(snap),
            soa_retry: 15,
            expiration_state: SecondaryExpirationState::Active,
            withdrawal_failures: 0,
            next_gen_id: 2,
        };
        let events = BoundedEventQueue::new(16);

        let first = step_expiration_withdrawal(&mut entry, &events, 200, || {
            Err(ServerError::ConfigValidation(String::from(
                "transient publication error",
            )))
        });
        assert!(!first);
        assert_eq!(
            entry.expiration_state,
            SecondaryExpirationState::WithdrawalPending
        );
        assert_eq!(entry.withdrawal_failures, 1);
        assert!(entry.last_snapshot.is_some());
        let recorded = events.snapshot();
        assert!(
            recorded
                .iter()
                .any(|ev| ev.level == EventLevel::Error && ev.message.contains("attempt 1"))
        );

        let second = step_expiration_withdrawal(&mut entry, &events, 201, || Ok(()));
        assert!(second);
        assert_eq!(entry.expiration_state, SecondaryExpirationState::Withdrawn);
        assert!(entry.last_snapshot.is_none());
        assert_eq!(entry.withdrawal_failures, 1);
    }
}

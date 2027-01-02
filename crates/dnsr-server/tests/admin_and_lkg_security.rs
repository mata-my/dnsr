//! Security regression tests for admin authentication, HTTP parsing, and secret-free LKG bundles.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_net::{TlsClientConfig, TlsTransport};
use dnsr_server::{
    DnsRuntime, LKG_BUNDLE_SCHEMA_VERSION, LkgBundle, load_config, parse_config_str,
    write_lkg_bundle_atomic,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "dnsr-server-sec-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.0.join(rel);
        fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn minimal_zone() -> &'static str {
    "$ORIGIN example.my.\n\
     $TTL 300\n\
     @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
     @ IN NS ns1.example.my.\n\
     ns1 IN A 192.0.2.1\n\
     www IN A 192.0.2.10\n"
}

async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn srv_01_and_04_lkg_strips_all_secrets_and_writes_0600_mode() {
    let dir = TempDirGuard::create();
    dir.write("example.zone", minimal_zone());
    let lkg_path = dir.0.join("bundle.lkg.toml");

    let config_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[observability]
admin_auth_token = \"admin-secret-xyz\"
admin_operator_token = \"operator-secret-xyz\"
admin_readonly_token = \"readonly-secret-xyz\"
[[tsig_keys]]
name = \"xfer.example.my.\"
algorithm = \"hmac-sha256\"
secret_b64 = \"dHNpZy1zZWNyZXQtdG9w\"
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
    let _ = parse_config_str(config_toml, &dir.0).unwrap();

    // Even if a caller manually constructs an LkgBundle containing plaintext secrets,
    // write_lkg_bundle_atomic strips all tokens and TSIG secrets before persisting to disk.
    let dirty_bundle = LkgBundle {
        schema_version: LKG_BUNDLE_SCHEMA_VERSION,
        publication_revision: 1,
        content_revision: 1,
        saved_at_epoch_secs: 1_700_000_000,
        config_toml: String::from(config_toml),
        inlined_zones: BTreeMap::new(),
        inlined_rpz: BTreeMap::new(),
        resolved_upstream_endpoints: BTreeMap::new(),
    };
    write_lkg_bundle_atomic(&lkg_path, &dirty_bundle).unwrap();
    let on_disk = fs::read_to_string(&lkg_path).unwrap();
    assert!(!on_disk.contains("admin-secret-xyz"));
    assert!(!on_disk.contains("operator-secret-xyz"));
    assert!(!on_disk.contains("readonly-secret-xyz"));
    assert!(!on_disk.contains("dHNpZy1zZWNyZXQtdG9w"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&lkg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "LKG bundle must be created with 0o600 mode");
    }
}

#[tokio::test]
async fn srv_02_unauthenticated_diagnostics_returns_403_and_admin_https_works() {
    let dir = TempDirGuard::create();
    dir.write("example.zone", minimal_zone());

    // 1. Unauthenticated /diagnostics/decisions fails closed with 403 Forbidden.
    let cfg_no_tok_path = dir.write(
        "no_tok.toml",
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         admin_http = \"127.0.0.1:0\"\n\
         [observability]\n\
         enabled = true\n\
         diagnostics_enabled = true\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"example.my.\"\n\
         file = \"example.zone\"\n",
    );
    let rt_no_tok = DnsRuntime::start(load_config(&cfg_no_tok_path).unwrap())
        .await
        .unwrap();
    let addr = rt_no_tok.admin_http_addr().unwrap();

    let diag_resp = send_raw_http(
        addr,
        b"GET /diagnostics/decisions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(diag_resp.starts_with("HTTP/1.1 403"), "got: {diag_resp}");

    // SRV-05: Transfer-Encoding -> 501, duplicate Content-Length -> 400.
    let te_resp = send_raw_http(
        addr,
        b"POST /admin/v1/command HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(te_resp.starts_with("HTTP/1.1 501"), "got: {te_resp}");

    let dup_cl_resp = send_raw_http(
        addr,
        b"POST /admin/v1/command HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        dup_cl_resp.starts_with("HTTP/1.1 400"),
        "got: {dup_cl_resp}"
    );

    rt_no_tok.shutdown().await;

    // 2. Native HTTPS admin_http with cyphr-pki test cert.
    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new("localhost", 1_700_000_000, 2_524_521_600)
        .with_dns_san("localhost")
        .with_server_auth(true);
    let issued = ca
        .issue_leaf(&req, cyphr_keys::KeyAlgorithm::EcdsaP256, &rng)
        .unwrap();
    let ca_pem = ca.ca_cert().pem().unwrap();
    let cert_pem = format!("{}{ca_pem}", issued.cert.pem().unwrap());
    let key_pem = issued
        .key_pkcs8_der
        .unwrap()
        .expose(|der| cyphr_keys::encode_pem("PRIVATE KEY", der))
        .unwrap();
    let cert_path = dir.write("admin.crt", &cert_pem);
    let key_path = dir.write("admin.key", &key_pem);

    let tls_cfg_path = dir.write(
        "tls.toml",
        &format!(
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             admin_http = \"127.0.0.1:0\"\n\
             [observability]\n\
             enabled = true\n\
             admin_auth_token = \"tls-admin-token\"\n\
             admin_tls_cert_pem = \"{}\"\n\
             admin_tls_key_pem = \"{}\"\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
            cert_path.display().to_string().replace('\\', "/"),
            key_path.display().to_string().replace('\\', "/")
        ),
    );
    let rt_tls = DnsRuntime::start(load_config(&tls_cfg_path).unwrap())
        .await
        .unwrap();
    let tls_addr = rt_tls.admin_http_addr().unwrap();

    let mut client_cfg = TlsClientConfig::new("localhost");
    client_cfg.custom_ca_pem = Some(ca_pem.into_bytes());
    let tls_client = TlsTransport::new(&client_cfg).unwrap();
    let mut tls_stream = tls_client
        .connect_tls(tls_addr, Duration::from_secs(2))
        .await
        .unwrap();
    tls_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tls_stream.flush().await.unwrap();
    let mut resp_bytes = Vec::new();
    let _ = tls_stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "got: {resp_str}");
    assert!(resp_str.contains("\"status\":\"ok\""));

    rt_tls.shutdown().await;
}

#[tokio::test]
async fn srv_05_doh_rejects_duplicate_content_length() {
    let dir = TempDirGuard::create();
    dir.write("example.zone", minimal_zone());
    let cfg_path = dir.write(
        "doh.toml",
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [listeners.doh]\n\
         listen = \"127.0.0.1:0\"\n\
         path = \"/dns-query\"\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"example.my.\"\n\
         file = \"example.zone\"\n",
    );
    let rt = DnsRuntime::start(load_config(&cfg_path).unwrap())
        .await
        .unwrap();
    let doh_addr = rt.local_doh_addr().unwrap();

    let resp = send_raw_http(
        doh_addr,
        b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nContent-Length: 12\r\nConnection: close\r\n\r\n0123456789ab",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "got: {resp}");
    assert!(resp.contains("duplicate Content-Length"));

    rt.shutdown().await;
}

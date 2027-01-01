//! Security regression tests for RFC 9018 DNS Cookies and network boundary limits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr};

use dnsr_net::{CookieConfig, CookieEngine, CookieVerifyOutcome};
use dnsr_proto::{
    EdnsOption, HeaderFlags, MessageBuilder, Name, OptRecord, Question, RecordClass, RecordType,
    ResourceLimits, WireWriter,
};

fn build_cookie_query(cookie_payload: &[u8]) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x7873,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation("cookie.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let mut opt = OptRecord::new(1232);
    opt.push_option(EdnsOption::Cookie(
        cookie_payload.to_vec().into_boxed_slice(),
    ));
    b.set_edns(&opt).unwrap();
    let len = b.finish().unwrap();
    buf[..len].to_vec()
}

#[test]
fn net_10_and_11_siphash_cookie_verification_and_badcookie_mode() {
    let engine = CookieEngine::new([0x42u8; 16]);
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let client_cookie = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let valid_opt = engine.make_cookie_option(client_ip, client_cookie);

    // Valid cookie passes in both optional and strict BADCOOKIE modes.
    let valid_query = build_cookie_query(&valid_opt);
    assert_eq!(
        engine.verify_query_cookie(client_ip, &valid_query, CookieConfig::default()),
        CookieVerifyOutcome::Valid
    );
    assert_eq!(
        engine.verify_query_cookie(
            client_ip,
            &valid_query,
            CookieConfig {
                require_valid_cookie: true
            },
        ),
        CookieVerifyOutcome::Valid
    );

    // Client-only cookie yields ClientOnly when optional, BadCookie when required.
    let client_only_query = build_cookie_query(&client_cookie);
    assert_eq!(
        engine.verify_query_cookie(client_ip, &client_only_query, CookieConfig::default()),
        CookieVerifyOutcome::ClientOnly(client_cookie)
    );
    assert_eq!(
        engine.verify_query_cookie(
            client_ip,
            &client_only_query,
            CookieConfig {
                require_valid_cookie: true
            },
        ),
        CookieVerifyOutcome::BadCookie
    );

    // Tampered server cookie always yields BadCookie.
    let mut bad_opt = valid_opt;
    bad_opt[23] ^= 0xff;
    let bad_query = build_cookie_query(&bad_opt);
    assert_eq!(
        engine.verify_query_cookie(client_ip, &bad_query, CookieConfig::default()),
        CookieVerifyOutcome::BadCookie
    );
}

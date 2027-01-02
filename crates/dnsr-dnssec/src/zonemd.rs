//! RFC 8976 zone message digest (`ZONEMD`, type `63`) computation and verification using
//! scheme `SIMPLE` (`1`) and hash algorithm `SHA-384` (`1`).

use cyphr_core::ct_eq;
use cyphr_dnssec::digests::compute_zonemd_sha384 as cyphr_zonemd_sha384;
use dnsr_proto::{
    Name, RData, RecordType, ResourceLimits, ResourceRecord, UnknownRData, WireWriter,
};

use crate::error::DnssecError;
use crate::trust::canonical_lowercase_wire;

/// RFC 8976 `ZONEMD` scheme `SIMPLE` (`1`).
pub const ZONEMD_SCHEME_SIMPLE: u8 = 1;

/// RFC 8976 `ZONEMD` hash algorithm `SHA-384` (`1`).
pub const ZONEMD_HASH_SHA384: u8 = 1;

/// Length of a SHA-384 digest in bytes.
pub const ZONEMD_SHA384_LEN: usize = 48;

const MAX_RDATA_WIRE_LEN: usize = u16::MAX as usize;

/// Builds an [`RData::Unknown`] holding an RFC 8976 `ZONEMD` (`TYPE63`) `SIMPLE` + `SHA-384`
/// wire payload.
#[must_use]
pub fn build_zonemd_sha384_rdata(serial: u32, digest: &[u8]) -> RData {
    let mut data = Vec::with_capacity(6usize.saturating_add(digest.len()));
    data.extend_from_slice(&serial.to_be_bytes());
    data.push(ZONEMD_SCHEME_SIMPLE);
    data.push(ZONEMD_HASH_SHA384);
    data.extend_from_slice(digest);
    RData::Unknown(UnknownRData::new(
        RecordType::ZONEMD,
        data.into_boxed_slice(),
    ))
}

/// Parses an RFC 8976 `ZONEMD` wire payload into `(serial, scheme, hash_algorithm, digest)`.
#[must_use]
pub fn parse_zonemd_rdata(rdata: &RData) -> Option<(u32, u8, u8, &[u8])> {
    let RData::Unknown(unknown) = rdata else {
        return None;
    };
    if unknown.rtype() != RecordType::ZONEMD {
        return None;
    }
    let data = unknown.as_bytes();
    let serial_bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
    let scheme = *data.get(4)?;
    let hash_alg = *data.get(5)?;
    let digest = data.get(6..)?;
    Some((u32::from_be_bytes(serial_bytes), scheme, hash_alg, digest))
}

/// Computes the RFC 8976 section 3.3 `SIMPLE` + `SHA-384` digest over `records` for `origin`.
///
/// Excludes the zone apex `ZONEMD` RRset and any apex `RRSIG` covering `ZONEMD`.
pub fn compute_zonemd_sha384(
    records: &[ResourceRecord],
    origin: &Name,
) -> Result<Vec<u8>, DnssecError> {
    struct CanonicalRr<'a> {
        owner: &'a Name,
        rtype: u16,
        rclass: u16,
        rdata: Vec<u8>,
        wire: Vec<u8>,
    }

    // RFC 8976 §3.3.2 / RFC 4034 §6.1: sort by canonical right-to-left owner name,
    // then record type, class, and canonical RDATA bytes.
    let mut canonical_rrs: Vec<CanonicalRr<'_>> = Vec::with_capacity(records.len());
    let mut scratch = vec![0u8; MAX_RDATA_WIRE_LEN];

    for rr in records {
        if rr.name == *origin {
            if rr.rtype() == RecordType::ZONEMD {
                continue;
            }
            if let RData::RRSIG(ref sig) = rr.rdata
                && sig.type_covered == RecordType::ZONEMD
            {
                continue;
            }
        }
        let mut writer = WireWriter::new(&mut scratch, ResourceLimits::DEFAULT);
        let written = rr.rdata.encode_canonical(&mut writer)?;
        let rdata_wire = scratch
            .get(..written)
            .ok_or(DnssecError::InvalidRrsig("canonical RDATA exceeded buffer"))?;
        let rdlen = u16::try_from(rdata_wire.len())
            .map_err(|_| DnssecError::InvalidRrsig("canonical RDATA exceeds u16 length"))?;

        let rtype_u16 = rr.rtype().to_u16();
        let rclass_u16 = rr.rclass.to_u16();
        let owner_wire = canonical_lowercase_wire(&rr.name);
        let mut wire = Vec::with_capacity(
            owner_wire
                .len()
                .saturating_add(10)
                .saturating_add(rdata_wire.len()),
        );
        wire.extend_from_slice(&owner_wire);
        wire.extend_from_slice(&rtype_u16.to_be_bytes());
        wire.extend_from_slice(&rclass_u16.to_be_bytes());
        wire.extend_from_slice(&rr.ttl.as_seconds().to_be_bytes());
        wire.extend_from_slice(&rdlen.to_be_bytes());
        wire.extend_from_slice(rdata_wire);
        canonical_rrs.push(CanonicalRr {
            owner: &rr.name,
            rtype: rtype_u16,
            rclass: rclass_u16,
            rdata: rdata_wire.to_vec(),
            wire,
        });
    }

    canonical_rrs.sort_by(|a, b| {
        a.owner
            .cmp(b.owner)
            .then_with(|| a.rtype.cmp(&b.rtype))
            .then_with(|| a.rclass.cmp(&b.rclass))
            .then_with(|| a.rdata.cmp(&b.rdata))
    });
    let mut canonical_bytes = Vec::new();
    for entry in canonical_rrs {
        canonical_bytes.extend_from_slice(&entry.wire);
    }
    Ok(cyphr_zonemd_sha384(&canonical_bytes).to_vec())
}

/// Verifies that at least one apex `ZONEMD` record (`SIMPLE` + `SHA-384`) matches the computed
/// canonical zone digest using constant-time comparison.
///
/// Returns `Ok(false)` when no apex `ZONEMD` record with scheme `1` and hash algorithm `1`
/// exists or when all matching records fail digest verification.
pub fn verify_zonemd_sha384(
    records: &[ResourceRecord],
    origin: &Name,
) -> Result<bool, DnssecError> {
    let apex_soa_serial = records.iter().find_map(|rr| {
        if rr.name == *origin
            && let RData::SOA(ref soa) = rr.rdata
        {
            Some(soa.serial.to_u32())
        } else {
            None
        }
    });
    let Some(expected_serial) = apex_soa_serial else {
        return Ok(false);
    };
    let mut candidates: Vec<&[u8]> = Vec::new();
    for rr in records {
        if rr.name == *origin
            && let Some((serial, scheme, hash_alg, digest)) = parse_zonemd_rdata(&rr.rdata)
            && serial == expected_serial
            && scheme == ZONEMD_SCHEME_SIMPLE
            && hash_alg == ZONEMD_HASH_SHA384
            && digest.len() == ZONEMD_SHA384_LEN
        {
            candidates.push(digest);
        }
    }
    if candidates.is_empty() {
        return Ok(false);
    }
    let expected = compute_zonemd_sha384(records, origin)?;
    Ok(candidates
        .iter()
        .any(|digest| ct_eq(expected.as_slice(), digest)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_proto::{RecordClass, Soa, Ttl};

    use super::*;

    fn sample_zone(origin: &Name) -> Vec<ResourceRecord> {
        let soa = ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: Name::from_presentation("ns1.example.org.").unwrap(),
                rname: Name::from_presentation("hostmaster.example.org.").unwrap(),
                serial: dnsr_proto::Serial::new(42),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        );
        let ns = ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NS(Name::from_presentation("ns1.example.org.").unwrap()),
        );
        let a = ResourceRecord::new(
            Name::from_presentation("www.example.org.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        );
        vec![soa, ns, a]
    }

    #[test]
    fn zonemd_sha384_verifies_authentic_zone_and_rejects_tampering() {
        let origin = Name::from_presentation("example.org.").unwrap();
        let mut records = sample_zone(&origin);
        let digest = compute_zonemd_sha384(&records, &origin).unwrap();
        assert_eq!(digest.len(), ZONEMD_SHA384_LEN);

        records.push(ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            build_zonemd_sha384_rdata(42, &digest),
        ));
        assert!(verify_zonemd_sha384(&records, &origin).unwrap());

        // Tampering a single IP byte breaks ZONEMD verification.
        if let Some(rr) = records
            .iter_mut()
            .find(|r| r.name == Name::from_presentation("www.example.org.").unwrap())
        {
            rr.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 11));
        }
        assert!(!verify_zonemd_sha384(&records, &origin).unwrap());
    }

    #[test]
    fn zonemd_sha384_uses_rfc4034_canonical_order_and_excludes_rrsig_zonemd() {
        let origin = Name::from_presentation("example.org.").unwrap();
        let z_a = Name::from_presentation("z.a.example.org.").unwrap();
        let b_rr = ResourceRecord::new(
            Name::from_presentation("b.example.org.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        );
        let za_rr = ResourceRecord::new(
            z_a.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert!(z_a < b_rr.name);

        let digest = compute_zonemd_sha384(&[b_rr.clone(), za_rr.clone()], &origin).unwrap();

        // Manually hash in RFC 4034 §6.1 right-to-left order: z.a.example.org. THEN b.example.org.
        let encode_rr = |rr: &ResourceRecord| -> Vec<u8> {
            let mut out = canonical_lowercase_wire(&rr.name);
            out.extend_from_slice(&rr.rtype().to_u16().to_be_bytes());
            out.extend_from_slice(&rr.rclass.to_u16().to_be_bytes());
            out.extend_from_slice(&rr.ttl.as_seconds().to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            let mut scratch = [0u8; 64];
            let mut w = WireWriter::new(&mut scratch, ResourceLimits::DEFAULT);
            let n = rr.rdata.encode_canonical(&mut w).unwrap();
            out.extend_from_slice(&scratch[..n]);
            out
        };
        let mut manual = encode_rr(&za_rr);
        manual.extend_from_slice(&encode_rr(&b_rr));
        assert_eq!(digest, cyphr_zonemd_sha384(&manual).as_slice());

        // Apex RRSIG(ZONEMD) must be excluded from digest calculation; include matching apex SOA
        // (`serial = 1`) per RFC 8976 §3.4.
        let soa_rr = ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: Name::from_presentation("ns1.example.org.").unwrap(),
                rname: Name::from_presentation("hostmaster.example.org.").unwrap(),
                serial: dnsr_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        );
        let digest_with_soa =
            compute_zonemd_sha384(&[soa_rr.clone(), b_rr.clone(), za_rr.clone()], &origin).unwrap();
        let rrsig_zonemd = ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::RRSIG(dnsr_proto::Rrsig {
                type_covered: RecordType::ZONEMD,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                signature_expiration: 2_000_000_000,
                signature_inception: 1_700_000_000,
                key_tag: 1234,
                signer_name: origin.clone(),
                signature: Box::from(&[0xAAu8; 64][..]),
            }),
        );
        let with_rrsig = vec![
            soa_rr,
            b_rr,
            za_rr,
            rrsig_zonemd,
            ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                Ttl::from_wire(300),
                build_zonemd_sha384_rdata(1, &digest_with_soa),
            ),
        ];
        assert!(verify_zonemd_sha384(&with_rrsig, &origin).unwrap());
    }
}

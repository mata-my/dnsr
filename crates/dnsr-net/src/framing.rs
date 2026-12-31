//! RFC 7766 section 8 two-octet big-endian TCP length-prefixed framing.

use dnsr_proto::DecodeError;

use crate::config::TransportLimits;
use crate::error::TransportError;

/// Number of bytes in the TCP DNS length prefix (RFC 7766 section 8).
pub const TCP_LEN_PREFIX_BYTES: usize = 2;

/// Validates a 2-octet big-endian TCP frame length prefix against `limits`.
pub fn read_tcp_frame_len(
    prefix: [u8; TCP_LEN_PREFIX_BYTES],
    limits: &TransportLimits,
) -> Result<usize, TransportError> {
    let len = usize::from(u16::from_be_bytes(prefix));
    limits.check_tcp_frame_len(len)?;
    Ok(len)
}

/// Encodes `msg` with a 2-octet big-endian length prefix into `out`.
///
/// Returns total bytes written (`2 + msg.len()`). On error, `out` is not modified.
pub fn encode_tcp_frame(
    msg: &[u8],
    out: &mut [u8],
    limits: &TransportLimits,
) -> Result<usize, TransportError> {
    limits.check_tcp_frame_len(msg.len())?;
    let len_u16 = u16::try_from(msg.len()).map_err(|_| TransportError::FrameTooLarge {
        len: msg.len(),
        max: limits.max_tcp_frame.min(usize::from(u16::MAX)),
    })?;
    let total =
        TCP_LEN_PREFIX_BYTES
            .checked_add(msg.len())
            .ok_or(TransportError::FrameTooLarge {
                len: msg.len(),
                max: limits.max_tcp_frame.min(usize::from(u16::MAX)),
            })?;
    if out.len() < total {
        return Err(TransportError::BufferTooSmall {
            required: total,
            available: out.len(),
        });
    }
    let Some((dst_prefix, rest)) = out.split_at_mut_checked(TCP_LEN_PREFIX_BYTES) else {
        return Err(TransportError::BufferTooSmall {
            required: total,
            available: out.len(),
        });
    };
    let Some(dst_body) = rest.get_mut(..msg.len()) else {
        return Err(TransportError::BufferTooSmall {
            required: total,
            available: out.len(),
        });
    };
    // Both destination sub-slices are distinct and validated above; write atomically.
    let prefix_bytes = len_u16.to_be_bytes();
    dst_prefix.copy_from_slice(&prefix_bytes);
    dst_body.copy_from_slice(msg);
    Ok(total)
}

/// Decodes one length-prefixed TCP DNS frame from the start of `bytes`.
///
/// Returns `(payload, consumed)` where `consumed == 2 + payload.len()`.
pub fn decode_tcp_frame<'a>(
    bytes: &'a [u8],
    limits: &TransportLimits,
) -> Result<(&'a [u8], usize), TransportError> {
    let prefix_slice = bytes
        .get(..TCP_LEN_PREFIX_BYTES)
        .ok_or(TransportError::Protocol(DecodeError::UnexpectedEof))?;
    let prefix: [u8; TCP_LEN_PREFIX_BYTES] = prefix_slice
        .try_into()
        .map_err(|_| TransportError::Protocol(DecodeError::UnexpectedEof))?;
    let payload_len = read_tcp_frame_len(prefix, limits)?;
    let total =
        TCP_LEN_PREFIX_BYTES
            .checked_add(payload_len)
            .ok_or(TransportError::FrameTooLarge {
                len: payload_len,
                max: limits.max_tcp_frame.min(usize::from(u16::MAX)),
            })?;
    let payload = bytes
        .get(TCP_LEN_PREFIX_BYTES..total)
        .ok_or(TransportError::Protocol(DecodeError::UnexpectedEof))?;
    Ok((payload, total))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn tcp_frame_round_trip_min_and_max() {
        let limits = TransportLimits::DEFAULT;
        let min_msg = [0x12u8; 12];
        let mut buf = vec![0u8; 14];
        let written = encode_tcp_frame(&min_msg, &mut buf, &limits).unwrap();
        assert_eq!(written, 14);
        assert_eq!(&buf[..2], &[0x00, 0x0C]);
        let (payload, consumed) = decode_tcp_frame(&buf, &limits).unwrap();
        assert_eq!(payload, &min_msg);
        assert_eq!(consumed, 14);

        let max_msg = vec![0xABu8; usize::from(u16::MAX)];
        let mut max_buf = vec![0u8; usize::from(u16::MAX) + TCP_LEN_PREFIX_BYTES];
        let max_written = encode_tcp_frame(&max_msg, &mut max_buf, &limits).unwrap();
        assert_eq!(max_written, usize::from(u16::MAX) + 2);
        let (max_payload, max_consumed) = decode_tcp_frame(&max_buf, &limits).unwrap();
        assert_eq!(max_payload.len(), usize::from(u16::MAX));
        assert_eq!(max_consumed, max_written);
    }

    #[test]
    fn rejects_empty_oversize_truncated_and_small_buffer() {
        let limits = TransportLimits::DEFAULT;
        let mut buf = [0u8; 16];

        assert!(matches!(
            encode_tcp_frame(&[], &mut buf, &limits),
            Err(TransportError::EmptyFrame)
        ));
        assert!(matches!(
            decode_tcp_frame(&[0x00, 0x00], &limits),
            Err(TransportError::EmptyFrame)
        ));

        let too_large = vec![0u8; usize::from(u16::MAX) + 1];
        let mut large_buf = vec![0u8; too_large.len() + 2];
        assert!(matches!(
            encode_tcp_frame(&too_large, &mut large_buf, &limits),
            Err(TransportError::FrameTooLarge { len: 65_536, .. })
        ));

        let strict_over = vec![0u8; TransportLimits::STRICT.max_tcp_frame + 1];
        assert!(matches!(
            encode_tcp_frame(&strict_over, &mut large_buf, &TransportLimits::STRICT),
            Err(TransportError::FrameTooLarge { .. })
        ));

        // Truncated 1-byte prefix and short payload.
        assert!(matches!(
            decode_tcp_frame(&[0x00], &limits),
            Err(TransportError::Protocol(DecodeError::UnexpectedEof))
        ));
        assert!(matches!(
            decode_tcp_frame(&[0x00, 0x05, 0x01, 0x02], &limits),
            Err(TransportError::Protocol(DecodeError::UnexpectedEof))
        ));

        // Buffer too small leaves destination untouched.
        let untouched = [0xEEu8; 4];
        let mut small = untouched;
        assert!(matches!(
            encode_tcp_frame(&[1, 2, 3], &mut small, &limits),
            Err(TransportError::BufferTooSmall {
                required: 5,
                available: 4,
            })
        ));
        assert_eq!(small, untouched);
    }
}

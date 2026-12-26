use crate::cipher_suite::{CipherSuite, FRAMING_VERSION};
use crate::errors::OpaqueSnakeError;

pub const HEADER_LEN: usize = 10;
const MAGIC: &[u8; 2] = b"OS";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ObjectKind {
    RegistrationRequest = 1,
    RegistrationResponse = 2,
    RegistrationUpload = 3,
    CredentialRequest = 4,
    CredentialResponse = 5,
    CredentialFinalization = 6,
    PasswordFile = 7,
    ServerSetup = 8,
}

impl ObjectKind {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::RegistrationRequest),
            2 => Some(Self::RegistrationResponse),
            3 => Some(Self::RegistrationUpload),
            4 => Some(Self::CredentialRequest),
            5 => Some(Self::CredentialResponse),
            6 => Some(Self::CredentialFinalization),
            7 => Some(Self::PasswordFile),
            8 => Some(Self::ServerSetup),
            _ => None,
        }
    }
}

/// Encode a canonical version-1 envelope around an opaque-ke payload.
pub fn encode(kind: ObjectKind, suite: CipherSuite, payload: &[u8]) -> Vec<u8> {
    let payload_len =
        u32::try_from(payload.len()).expect("opaque-ke payload exceeds the envelope length field");
    let mut encoded = Vec::with_capacity(HEADER_LEN + payload.len());
    encoded.extend_from_slice(MAGIC);
    encoded.push(FRAMING_VERSION);
    encoded.push(kind as u8);
    encoded.extend_from_slice(&suite.id().to_be_bytes());
    encoded.extend_from_slice(&payload_len.to_be_bytes());
    encoded.extend_from_slice(payload);
    encoded
}

/// Decode and validate an envelope, returning its suite and exact payload.
pub fn decode<F>(
    data: &[u8],
    expected_kind: ObjectKind,
    expected_payload_len: F,
) -> Result<(CipherSuite, &[u8]), OpaqueSnakeError>
where
    F: FnOnce(CipherSuite) -> usize,
{
    if data.len() < HEADER_LEN {
        return Err(serialization("Envelope is shorter than its header"));
    }
    if &data[0..2] != MAGIC {
        return Err(serialization("Invalid envelope magic"));
    }
    if data[2] != FRAMING_VERSION {
        return Err(serialization(format!(
            "Unsupported envelope version: {}",
            data[2]
        )));
    }

    let kind = ObjectKind::from_u8(data[3])
        .ok_or_else(|| serialization(format!("Unknown object kind: {}", data[3])))?;
    if kind != expected_kind {
        return Err(serialization(format!(
            "Unexpected object kind: expected {:?}, got {:?}",
            expected_kind, kind
        )));
    }

    let suite_id = u16::from_be_bytes([data[4], data[5]]);
    let suite = CipherSuite::from_id(suite_id)
        .ok_or_else(|| serialization(format!("Unknown cipher suite ID: {suite_id}")))?;

    let payload_len = u32::from_be_bytes([data[6], data[7], data[8], data[9]]) as usize;
    let envelope_len = HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| serialization("Envelope length overflow"))?;
    if data.len() != envelope_len {
        return Err(serialization(format!(
            "Envelope length mismatch: header declares {payload_len} payload bytes, got {}",
            data.len() - HEADER_LEN
        )));
    }

    let payload = &data[HEADER_LEN..];
    let expected_len = expected_payload_len(suite);
    if payload.len() != expected_len {
        return Err(serialization(format!(
            "Invalid {:?} payload length for {}: expected {expected_len}, got {}",
            kind,
            suite.canonical_name(),
            payload.len()
        )));
    }

    Ok((suite, payload))
}

/// Require an object's canonical re-encoding to match the original input.
pub fn ensure_canonical(
    data: &[u8],
    kind: ObjectKind,
    suite: CipherSuite,
    payload: &[u8],
) -> Result<(), OpaqueSnakeError> {
    if encode(kind, suite, payload).as_slice() != data {
        return Err(serialization("Non-canonical envelope encoding"));
    }
    Ok(())
}

fn serialization(message: impl Into<String>) -> OpaqueSnakeError {
    OpaqueSnakeError::Serialization(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &[u8] = &[0xaa; 48];

    fn expected_len(_: CipherSuite) -> usize {
        PAYLOAD.len()
    }

    #[test]
    fn layout_is_stable() {
        let encoded = encode(ObjectKind::RegistrationRequest, CipherSuite::P384, PAYLOAD);
        assert_eq!(&encoded[0..2], b"OS");
        assert_eq!(encoded[2], 1);
        assert_eq!(encoded[3], 1);
        assert_eq!(&encoded[4..6], &[0, 1]);
        assert_eq!(&encoded[6..10], &[0, 0, 0, 48]);
        assert_eq!(&encoded[10..], PAYLOAD);
        assert_eq!(
            decode(&encoded, ObjectKind::RegistrationRequest, expected_len).unwrap(),
            (CipherSuite::P384, PAYLOAD)
        );
    }

    #[test]
    fn rejects_malformed_envelopes() {
        let valid = encode(
            ObjectKind::CredentialFinalization,
            CipherSuite::P521,
            PAYLOAD,
        );

        assert!(decode(
            &valid[..9],
            ObjectKind::CredentialFinalization,
            expected_len
        )
        .is_err());

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 1;
        assert!(decode(&bad_magic, ObjectKind::CredentialFinalization, expected_len).is_err());

        let mut bad_version = valid.clone();
        bad_version[2] = 2;
        assert!(decode(
            &bad_version,
            ObjectKind::CredentialFinalization,
            expected_len
        )
        .is_err());

        let mut bad_kind = valid.clone();
        bad_kind[3] = 0xff;
        assert!(decode(&bad_kind, ObjectKind::CredentialFinalization, expected_len).is_err());

        assert!(decode(&valid, ObjectKind::CredentialRequest, expected_len).is_err());

        let mut bad_suite = valid.clone();
        bad_suite[4..6].copy_from_slice(&0xffffu16.to_be_bytes());
        assert!(decode(&bad_suite, ObjectKind::CredentialFinalization, expected_len).is_err());

        let mut bad_length = valid.clone();
        bad_length[6..10].copy_from_slice(&49u32.to_be_bytes());
        assert!(decode(
            &bad_length,
            ObjectKind::CredentialFinalization,
            expected_len
        )
        .is_err());

        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(decode(&trailing, ObjectKind::CredentialFinalization, expected_len).is_err());

        let mut wrong_payload_len = valid.clone();
        wrong_payload_len[6..10].copy_from_slice(&47u32.to_be_bytes());
        wrong_payload_len.pop();
        assert!(decode(
            &wrong_payload_len,
            ObjectKind::CredentialFinalization,
            expected_len
        )
        .is_err());
    }

    #[test]
    fn canonical_encoding_is_required() {
        let valid = encode(ObjectKind::PasswordFile, CipherSuite::P384, PAYLOAD);
        assert!(
            ensure_canonical(&valid, ObjectKind::PasswordFile, CipherSuite::P384, PAYLOAD).is_ok()
        );
        assert!(
            ensure_canonical(&valid, ObjectKind::PasswordFile, CipherSuite::P521, PAYLOAD).is_err()
        );
    }

    #[test]
    fn decoder_fuzz_smoke_never_panics() {
        let valid = encode(
            ObjectKind::CredentialFinalization,
            CipherSuite::P521,
            PAYLOAD,
        );
        let mut random_state = 0x4f70617175655f73u64;

        for index in 0..2_000 {
            let mut candidate = valid.clone();
            for _ in 0..=(index % 4) {
                random_state = next_random(&mut random_state);
                let position = random_state as usize % candidate.len();
                candidate[position] ^= (random_state >> 32) as u8;
            }
            match index % 6 {
                0 => {
                    candidate.pop();
                }
                1 => candidate.push(index as u8),
                2 => {
                    random_state = next_random(&mut random_state);
                    let length = random_state as usize % (candidate.len() + 1);
                    candidate.truncate(length);
                }
                _ => {}
            }

            if let Ok((_, payload)) =
                decode(&candidate, ObjectKind::CredentialFinalization, expected_len)
            {
                assert_eq!(payload.len(), PAYLOAD.len());
            }
        }
    }

    fn next_random(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }
}

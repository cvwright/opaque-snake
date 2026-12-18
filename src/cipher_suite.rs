use opaque_ke::CipherSuite;

/// Default cipher suite using NIST P-384 with SHA-384 and Argon2 key stretching.
pub struct DefaultCipherSuite;

impl CipherSuite for DefaultCipherSuite {
    type OprfCs = p384::NistP384;
    type KeyExchange = opaque_ke::TripleDh<p384::NistP384, sha2::Sha384>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

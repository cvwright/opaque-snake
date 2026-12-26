use opaque_ke::CipherSuite as OpaqueCipherSuite;
use pyo3::class::basic::CompareOp;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyInt;

pub const FRAMING_VERSION: u8 = 1;
const LOGIN_CONTEXT_PREFIX: &[u8] = b"opaque-snake-login-context\x00";

/// Cipher suites supported by opaque-snake.
#[pyclass(module = "opaque_snake")]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u16)]
pub enum CipherSuite {
    #[pyo3(name = "P384_SHA384_3DH_ARGON2_V1")]
    P384 = 1,
    #[pyo3(name = "P521_SHA512_3DH_ARGON2_V1")]
    P521 = 2,
}

impl Default for CipherSuite {
    fn default() -> Self {
        Self::P384
    }
}

impl CipherSuite {
    pub const fn id(self) -> u16 {
        self as u16
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::P384 => "p384-sha384-3dh-argon2-v1",
            Self::P521 => "p521-sha512-3dh-argon2-v1",
        }
    }

    const fn variant_name(self) -> &'static str {
        match self {
            Self::P384 => "P384_SHA384_3DH_ARGON2_V1",
            Self::P521 => "P521_SHA512_3DH_ARGON2_V1",
        }
    }

    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::P384),
            2 => Some(Self::P521),
            _ => None,
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<Self> {
        match name {
            "p384-sha384-3dh-argon2-v1" => Some(Self::P384),
            "p521-sha512-3dh-argon2-v1" => Some(Self::P521),
            _ => None,
        }
    }

    pub const fn hash_len(self) -> usize {
        match self {
            Self::P384 => 48,
            Self::P521 => 64,
        }
    }

    pub const fn scalar_len(self) -> usize {
        match self {
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    pub const fn compressed_point_len(self) -> usize {
        match self {
            Self::P384 => 49,
            Self::P521 => 67,
        }
    }

    /// Serialized ServerSetup length: OPRF seed, private scalar, and dummy PK.
    pub const fn server_setup_len(self) -> usize {
        self.hash_len() + self.scalar_len() + self.compressed_point_len()
    }

    /// Canonical application context bound into the OPAQUE login transcript.
    pub fn login_context(self) -> Vec<u8> {
        let name = self.canonical_name().as_bytes();
        let name_len = u16::try_from(name.len()).expect("canonical suite name is too long");
        let mut context = Vec::with_capacity(LOGIN_CONTEXT_PREFIX.len() + 1 + 2 + 2 + name.len());
        context.extend_from_slice(LOGIN_CONTEXT_PREFIX);
        context.push(FRAMING_VERSION);
        context.extend_from_slice(&self.id().to_be_bytes());
        context.extend_from_slice(&name_len.to_be_bytes());
        context.extend_from_slice(name);
        context
    }
}

#[pymethods]
impl CipherSuite {
    /// Canonical string identifier for this suite.
    #[getter]
    fn value(&self) -> &'static str {
        self.canonical_name()
    }

    fn __str__(&self) -> &'static str {
        self.canonical_name()
    }

    fn __int__(&self) -> u16 {
        self.id()
    }

    /// Compare only with native suite members and exact Python integers.
    fn __richcmp__(
        &self,
        other: &Bound<'_, PyAny>,
        op: CompareOp,
        py: Python<'_>,
    ) -> PyResult<PyObject> {
        let other_id = if let Ok(other_suite) = other.extract::<CipherSuite>() {
            Some(other_suite.id())
        } else if other.is_exact_instance_of::<PyInt>() {
            other.extract::<u16>().ok()
        } else {
            None
        };
        let Some(other_id) = other_id else {
            return Ok(py.NotImplemented());
        };

        let equal = self.id() == other_id;
        let result = match op {
            CompareOp::Eq => equal,
            CompareOp::Ne => !equal,
            _ => return Ok(py.NotImplemented()),
        };
        Ok(result.into_pyobject(py)?.to_owned().into_any().unbind())
    }

    /// Hash consistently with the equal integer suite ID.
    fn __hash__(&self) -> u64 {
        u64::from(self.id())
    }

    /// Construct a suite from its canonical string identifier.
    #[staticmethod]
    fn from_value(value: &str) -> PyResult<Self> {
        Self::from_canonical_name(value)
            .ok_or_else(|| PyValueError::new_err(format!("Unknown cipher suite: {value}")))
    }

    /// Reconstruct through the class attribute to preserve member identity.
    fn __reduce__(&self, py: Python<'_>) -> PyResult<(PyObject, (PyObject, &'static str))> {
        let getattr = py.import("builtins")?.getattr("getattr")?.unbind();
        let class = py.get_type::<Self>().into_any().unbind();
        Ok((getattr, (class, self.variant_name())))
    }
}

/// Extract either a native CipherSuite member or its canonical string value.
pub fn extract_suite(value: &Bound<'_, PyAny>) -> PyResult<CipherSuite> {
    if let Ok(suite) = value.extract::<CipherSuite>() {
        return Ok(suite);
    }
    if let Ok(name) = value.extract::<String>() {
        return CipherSuite::from_canonical_name(&name)
            .ok_or_else(|| PyValueError::new_err(format!("Unknown cipher suite: {name}")));
    }
    Err(PyValueError::new_err(
        "suite must be a CipherSuite or canonical suite name",
    ))
}

/// NIST P-384, SHA-384, TripleDH, and the version-1 Argon2 profile.
pub struct P384CipherSuite;

impl OpaqueCipherSuite for P384CipherSuite {
    type OprfCs = p384::NistP384;
    type KeyExchange = opaque_ke::TripleDh<p384::NistP384, sha2::Sha384>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

/// NIST P-521, SHA-512, TripleDH, and the version-1 Argon2 profile.
pub struct P521CipherSuite;

impl OpaqueCipherSuite for P521CipherSuite {
    type OprfCs = p521::NistP521;
    type KeyExchange = opaque_ke::TripleDh<p521::NistP521, sha2::Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

/// Construct the explicit Argon2 profile identified by suite version 1.
///
/// This is the intended OWASP minimum floor for v1, not a per-installation
/// default. Raising it requires a new suite ID and re-registration.
pub fn argon2_profile() -> opaque_ke::argon2::Argon2<'static> {
    let params = opaque_ke::argon2::Params::new(19 * 1024, 2, 1, None)
        .expect("the version-1 Argon2 parameters are valid");
    opaque_ke::argon2::Argon2::new(
        opaque_ke::argon2::Algorithm::Argon2id,
        opaque_ke::argon2::Version::V0x13,
        params,
    )
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn registry_ids_and_names_are_stable() {
        assert_eq!(CipherSuite::P384.id(), 1);
        assert_eq!(CipherSuite::P521.id(), 2);
        assert_eq!(CipherSuite::from_id(1), Some(CipherSuite::P384));
        assert_eq!(CipherSuite::from_id(2), Some(CipherSuite::P521));
        assert_eq!(CipherSuite::from_id(0), None);
        assert_eq!(CipherSuite::from_id(3), None);
        assert_eq!(
            CipherSuite::from_canonical_name("p384-sha384-3dh-argon2-v1"),
            Some(CipherSuite::P384)
        );
        assert_eq!(
            CipherSuite::from_canonical_name("p521-sha512-3dh-argon2-v1"),
            Some(CipherSuite::P521)
        );
        assert_eq!(CipherSuite::from_canonical_name("P-384"), None);
    }

    #[test]
    fn suite_lengths_match_the_curves_and_hashes() {
        assert_eq!(CipherSuite::P384.hash_len(), 48);
        assert_eq!(CipherSuite::P384.scalar_len(), 48);
        assert_eq!(CipherSuite::P384.compressed_point_len(), 49);
        assert_eq!(CipherSuite::P384.server_setup_len(), 145);
        assert_eq!(CipherSuite::P521.hash_len(), 64);
        assert_eq!(CipherSuite::P521.scalar_len(), 66);
        assert_eq!(CipherSuite::P521.compressed_point_len(), 67);
        assert_eq!(CipherSuite::P521.server_setup_len(), 197);
    }

    #[test]
    fn login_context_matches_fixed_vectors() {
        let p384 = CipherSuite::P384.login_context();
        let p521 = CipherSuite::P521.login_context();

        assert_eq!(
            encode_hex(&p384),
            "6f70617175652d736e616b652d6c6f67696e2d636f6e74657874000100010019703338342d7368613338342d3364682d6172676f6e322d7631"
        );
        assert_eq!(
            encode_hex(&p521),
            "6f70617175652d736e616b652d6c6f67696e2d636f6e74657874000100020019703532312d7368613531322d3364682d6172676f6e322d7631"
        );
        assert_ne!(p384, p521);
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().fold(
            String::with_capacity(bytes.len() * 2),
            |mut output, byte| {
                write!(output, "{byte:02x}").expect("writing to a String cannot fail");
                output
            },
        )
    }

    #[test]
    fn argon2_profile_matches_fixed_vectors() {
        assert_argon2_vector(
            48,
            "d699f3c45e8d19976e2388fdc25b989575cee571de1fb4731e451ec13c1143df10202a1213f7f11f09c38a338c537849",
        );
        assert_argon2_vector(
            64,
            "df662b8179a3f3b3e3d79697a569ff6d7240ed9de5244e93653d5765952ac273715ca9907c84620c1d3335e0ddc6ab8e330ef90318048740b596c839a13a6ae2",
        );
    }

    fn assert_argon2_vector(output_len: usize, expected: &str) {
        let mut output = vec![0u8; output_len];
        argon2_profile()
            .hash_password_into(b"opaque-snake suite v1", &[0u8; 16], &mut output)
            .unwrap();
        let actual = encode_hex(&output);
        assert_eq!(actual, expected);
    }
}

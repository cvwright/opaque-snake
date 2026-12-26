use opaque_ke::generic_array::typenum::Unsigned;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::cipher_suite::{CipherSuite, P384CipherSuite, P521CipherSuite};
use crate::envelope::{self, ObjectKind};
use crate::errors::{require_suite, OpaqueSnakeError};

macro_rules! define_suite_message {
    (
        $(#[$meta:meta])*
        $name:ident, $inner:ident, $kind:expr, $opaque:ident, $len:ident
    ) => {
        #[derive(Clone)]
        pub(crate) enum $inner {
            P384(opaque_ke::$opaque<P384CipherSuite>),
            P521(opaque_ke::$opaque<P521CipherSuite>),
        }

        $(#[$meta])*
        #[pyclass(module = "opaque_snake")]
        #[derive(Clone)]
        pub struct $name {
            inner: $inner,
        }

        impl $name {
            pub(crate) fn new_p384(inner: opaque_ke::$opaque<P384CipherSuite>) -> Self {
                Self {
                    inner: $inner::P384(inner),
                }
            }

            pub(crate) fn new_p521(inner: opaque_ke::$opaque<P521CipherSuite>) -> Self {
                Self {
                    inner: $inner::P521(inner),
                }
            }

            pub(crate) fn inner(&self) -> &$inner {
                &self.inner
            }

            pub(crate) fn cipher_suite(&self) -> CipherSuite {
                match &self.inner {
                    $inner::P384(_) => CipherSuite::P384,
                    $inner::P521(_) => CipherSuite::P521,
                }
            }

            fn serialized_payload(&self) -> Vec<u8> {
                match &self.inner {
                    $inner::P384(inner) => inner.serialize().to_vec(),
                    $inner::P521(inner) => inner.serialize().to_vec(),
                }
            }

            fn ensure_canonical(&self, data: &[u8]) -> Result<(), OpaqueSnakeError> {
                envelope::ensure_canonical(
                    data,
                    $kind,
                    self.cipher_suite(),
                    &self.serialized_payload(),
                )
            }
        }

        #[pymethods]
        impl $name {
            /// Serialize to a versioned, suite-identified envelope.
            fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
                let encoded = envelope::encode(
                    $kind,
                    self.cipher_suite(),
                    &self.serialized_payload(),
                );
                PyBytes::new(py, &encoded)
            }

            /// Deserialize and strictly validate a versioned envelope.
            #[staticmethod]
            fn from_bytes(data: &[u8]) -> PyResult<Self> {
                let (suite, payload) = envelope::decode(data, $kind, |suite| match suite {
                    CipherSuite::P384 => {
                        opaque_ke::$len::<P384CipherSuite>::USIZE
                    }
                    CipherSuite::P521 => {
                        opaque_ke::$len::<P521CipherSuite>::USIZE
                    }
                })?;

                let result = match suite {
                    CipherSuite::P384 => Self::new_p384(
                        opaque_ke::$opaque::<P384CipherSuite>::deserialize(payload)
                            .map_err(|e| OpaqueSnakeError::Serialization(e.to_string()))?,
                    ),
                    CipherSuite::P521 => Self::new_p521(
                        opaque_ke::$opaque::<P521CipherSuite>::deserialize(payload)
                            .map_err(|e| OpaqueSnakeError::Serialization(e.to_string()))?,
                    ),
                };
                result.ensure_canonical(data)?;
                Ok(result)
            }

            /// Cipher suite used by this object.
            #[getter]
            fn suite(&self) -> CipherSuite {
                self.cipher_suite()
            }
        }
    };
}

define_suite_message!(
    /// Client's initial registration message.
    RegistrationRequest,
    RegistrationRequestInner,
    ObjectKind::RegistrationRequest,
    RegistrationRequest,
    RegistrationRequestLen
);

define_suite_message!(
    /// Server's registration response message.
    RegistrationResponse,
    RegistrationResponseInner,
    ObjectKind::RegistrationResponse,
    RegistrationResponse,
    RegistrationResponseLen
);

define_suite_message!(
    /// Client's final registration message.
    RegistrationUpload,
    RegistrationUploadInner,
    ObjectKind::RegistrationUpload,
    RegistrationUpload,
    RegistrationUploadLen
);

define_suite_message!(
    /// Client's initial login message.
    CredentialRequest,
    CredentialRequestInner,
    ObjectKind::CredentialRequest,
    CredentialRequest,
    CredentialRequestLen
);

define_suite_message!(
    /// Server's login response message.
    CredentialResponse,
    CredentialResponseInner,
    ObjectKind::CredentialResponse,
    CredentialResponse,
    CredentialResponseLen
);

define_suite_message!(
    /// Client's final login message.
    CredentialFinalization,
    CredentialFinalizationInner,
    ObjectKind::CredentialFinalization,
    CredentialFinalization,
    CredentialFinalizationLen
);

define_suite_message!(
    /// Stored credential for a registered user.
    ///
    /// This must be stored securely on the server. It contains no
    /// information that would allow recovering the user's password.
    PasswordFile,
    PasswordFileInner,
    ObjectKind::PasswordFile,
    ServerRegistration,
    ServerRegistrationLen
);

macro_rules! define_suite_state {
    (
        $(#[$meta:meta])*
        $name:ident, $inner:ident, $opaque:ident
    ) => {
        pub(crate) enum $inner {
            P384(opaque_ke::$opaque<P384CipherSuite>),
            P521(opaque_ke::$opaque<P521CipherSuite>),
        }

        $(#[$meta])*
        #[pyclass(module = "opaque_snake")]
        pub struct $name {
            suite: CipherSuite,
            inner: Option<$inner>,
        }

        impl $name {
            pub(crate) fn new_p384(inner: opaque_ke::$opaque<P384CipherSuite>) -> Self {
                Self {
                    suite: CipherSuite::P384,
                    inner: Some($inner::P384(inner)),
                }
            }

            pub(crate) fn new_p521(inner: opaque_ke::$opaque<P521CipherSuite>) -> Self {
                Self {
                    suite: CipherSuite::P521,
                    inner: Some($inner::P521(inner)),
                }
            }

            pub(crate) fn cipher_suite(&self) -> CipherSuite {
                match &self.inner {
                    Some($inner::P384(_)) => CipherSuite::P384,
                    Some($inner::P521(_)) => CipherSuite::P521,
                    None => self.suite,
                }
            }

            /// Validate the actual variant and cached label before taking state.
            pub(crate) fn validate_suite(
                &self,
                expected: CipherSuite,
            ) -> Result<(), OpaqueSnakeError> {
                let actual = self.cipher_suite();
                require_suite(expected, actual)?;
                require_suite(self.suite, actual)
            }

            pub(crate) fn take(&mut self) -> Option<$inner> {
                self.inner.take()
            }
        }

        #[pymethods]
        impl $name {
            /// Cipher suite used by this state.
            #[getter]
            fn suite(&self) -> CipherSuite {
                self.cipher_suite()
            }
        }
    };
}

define_suite_state!(
    /// Single-use, non-serializable client registration state.
    /// Validated finish attempts consume state; suite mismatches do not.
    ClientRegistrationState,
    ClientRegistrationStateInner,
    ClientRegistration
);

define_suite_state!(
    /// Single-use, non-serializable client login state.
    /// Success and authentication failure consume state; suite mismatches do not.
    ClientLoginState,
    ClientLoginStateInner,
    ClientLogin
);

define_suite_state!(
    /// Single-use, non-serializable server login state.
    /// Success and authentication failure consume state; suite mismatches do not.
    ServerLoginState,
    ServerLoginStateInner,
    ServerLogin
);

/// Keys derived from a successful authentication.
#[pyclass(module = "opaque_snake")]
#[derive(Clone)]
pub struct SessionKeys {
    suite: CipherSuite,
    session_key: Vec<u8>,
    export_key: Option<Vec<u8>>,
}

impl SessionKeys {
    pub(crate) fn new(
        suite: CipherSuite,
        session_key: Vec<u8>,
        export_key: Option<Vec<u8>>,
    ) -> Self {
        Self {
            suite,
            session_key,
            export_key,
        }
    }
}

#[pymethods]
impl SessionKeys {
    /// Cipher suite that determines the key lengths.
    #[getter]
    fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// Shared session key: 48 bytes for P-384, 64 bytes for P-521.
    #[getter]
    fn session_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.session_key)
    }

    /// Export key: 48 bytes for P-384, 64 bytes for P-521; client-side only.
    #[getter]
    fn export_key<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.export_key.as_ref().map(|key| PyBytes::new(py, key))
    }
}

/// Result of completing client registration.
#[pyclass(module = "opaque_snake")]
pub struct RegistrationResult {
    upload: RegistrationUpload,
    export_key: Vec<u8>,
    server_s_pk: Vec<u8>,
}

impl RegistrationResult {
    pub(crate) fn new(
        upload: RegistrationUpload,
        export_key: Vec<u8>,
        server_s_pk: Vec<u8>,
    ) -> Self {
        Self {
            upload,
            export_key,
            server_s_pk,
        }
    }
}

#[pymethods]
impl RegistrationResult {
    /// Cipher suite used for this registration.
    #[getter]
    fn suite(&self) -> CipherSuite {
        self.upload.cipher_suite()
    }

    /// Message to send to the server to complete registration.
    #[getter]
    pub(crate) fn upload(&self) -> RegistrationUpload {
        self.upload.clone()
    }

    /// Export key tied to this specific registration.
    #[getter]
    fn export_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.export_key)
    }

    /// Server's compressed static public key (49 bytes for P-384, 67 for P-521).
    #[getter]
    fn server_s_pk<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.server_s_pk)
    }
}

/// Result of completing client login.
#[pyclass(module = "opaque_snake")]
pub struct LoginResult {
    finalization: CredentialFinalization,
    session_keys: SessionKeys,
}

impl LoginResult {
    pub(crate) fn new(finalization: CredentialFinalization, session_keys: SessionKeys) -> Self {
        Self {
            finalization,
            session_keys,
        }
    }
}

#[pymethods]
impl LoginResult {
    /// Cipher suite used for this login.
    #[getter]
    fn suite(&self) -> CipherSuite {
        self.finalization.cipher_suite()
    }

    /// Message to send to the server to complete login.
    #[getter]
    pub(crate) fn finalization(&self) -> CredentialFinalization {
        self.finalization.clone()
    }

    /// Derived session keys.
    #[getter]
    fn session_keys(&self) -> SessionKeys {
        self.session_keys.clone()
    }
}

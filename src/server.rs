use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::cipher_suite::{extract_suite, CipherSuite, P384CipherSuite, P521CipherSuite};
use crate::envelope::{self, ObjectKind};
use crate::errors::{require_suite, OpaqueSnakeError};
use crate::messages::{
    CredentialFinalization, CredentialFinalizationInner, CredentialRequest, CredentialRequestInner,
    CredentialResponse, PasswordFile, PasswordFileInner, RegistrationRequest,
    RegistrationRequestInner, RegistrationResponse, RegistrationUpload, RegistrationUploadInner,
    ServerLoginState, ServerLoginStateInner, SessionKeys,
};

enum ServerSetupInner {
    P384(opaque_ke::ServerSetup<P384CipherSuite>),
    P521(opaque_ke::ServerSetup<P521CipherSuite>),
}

impl ServerSetupInner {
    fn cipher_suite(&self) -> CipherSuite {
        match self {
            Self::P384(_) => CipherSuite::P384,
            Self::P521(_) => CipherSuite::P521,
        }
    }
}

/// Server-side OPAQUE protocol handler for one cipher suite.
///
/// The server maintains a suite-specific ServerSetup that should be persisted
/// across restarts. User password files are stored separately.
#[pyclass(module = "opaque_snake")]
pub struct OpaqueServer {
    setup: ServerSetupInner,
    #[cfg(test)]
    context_override: Option<Vec<u8>>,
}

impl OpaqueServer {
    fn with_suite(suite: CipherSuite) -> Self {
        let mut rng = rand::thread_rng();
        let setup = match suite {
            CipherSuite::P384 => {
                ServerSetupInner::P384(opaque_ke::ServerSetup::<P384CipherSuite>::new(&mut rng))
            }
            CipherSuite::P521 => {
                ServerSetupInner::P521(opaque_ke::ServerSetup::<P521CipherSuite>::new(&mut rng))
            }
        };
        Self {
            setup,
            #[cfg(test)]
            context_override: None,
        }
    }

    fn login_context(&self) -> Vec<u8> {
        #[cfg(test)]
        if let Some(context) = &self.context_override {
            return context.clone();
        }
        self.suite().login_context()
    }

    #[cfg(test)]
    fn set_context_override(&mut self, context: Vec<u8>) {
        self.context_override = Some(context);
    }

    fn serialized_payload(&self) -> Vec<u8> {
        match &self.setup {
            ServerSetupInner::P384(setup) => setup.serialize().to_vec(),
            ServerSetupInner::P521(setup) => setup.serialize().to_vec(),
        }
    }
}

#[pymethods]
impl OpaqueServer {
    /// Create a new server setup. The default suite is P-384.
    #[new]
    #[pyo3(signature = (suite=None))]
    fn new(suite: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let suite = match suite {
            Some(value) => extract_suite(value)?,
            None => CipherSuite::default(),
        };
        Ok(Self::with_suite(suite))
    }

    /// Restore a server setup from a strict, suite-identified envelope.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        let (suite, payload) = envelope::decode(data, ObjectKind::ServerSetup, |suite| {
            suite.server_setup_len()
        })?;
        let result = match suite {
            CipherSuite::P384 => Self {
                setup: ServerSetupInner::P384(
                    opaque_ke::ServerSetup::<P384CipherSuite>::deserialize(payload)
                        .map_err(|e| OpaqueSnakeError::Serialization(e.to_string()))?,
                ),
                #[cfg(test)]
                context_override: None,
            },
            CipherSuite::P521 => Self {
                setup: ServerSetupInner::P521(
                    opaque_ke::ServerSetup::<P521CipherSuite>::deserialize(payload)
                        .map_err(|e| OpaqueSnakeError::Serialization(e.to_string()))?,
                ),
                #[cfg(test)]
                context_override: None,
            },
        };
        envelope::ensure_canonical(
            data,
            ObjectKind::ServerSetup,
            suite,
            &result.serialized_payload(),
        )?;
        Ok(result)
    }

    /// Cipher suite used by this server and its setup.
    #[getter]
    fn suite(&self) -> CipherSuite {
        self.setup.cipher_suite()
    }

    /// Serialize the server setup for persistent storage.
    ///
    /// This contains the server's private key and must be kept secret.
    fn export_setup<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let encoded = envelope::encode(
            ObjectKind::ServerSetup,
            self.suite(),
            &self.serialized_payload(),
        );
        PyBytes::new(py, &encoded)
    }

    /// Process a client registration request.
    fn create_registration_response(
        &self,
        request: &RegistrationRequest,
        user_id: &str,
    ) -> PyResult<RegistrationResponse> {
        require_suite(self.suite(), request.cipher_suite())?;
        match (&self.setup, request.inner()) {
            (ServerSetupInner::P384(setup), RegistrationRequestInner::P384(request)) => {
                let result = opaque_ke::ServerRegistration::<P384CipherSuite>::start(
                    setup,
                    request.clone(),
                    user_id.as_bytes(),
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok(RegistrationResponse::new_p384(result.message))
            }
            (ServerSetupInner::P521(setup), RegistrationRequestInner::P521(request)) => {
                let result = opaque_ke::ServerRegistration::<P521CipherSuite>::start(
                    setup,
                    request.clone(),
                    user_id.as_bytes(),
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok(RegistrationResponse::new_p521(result.message))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }

    /// Complete registration and create a password file.
    fn finish_registration(&self, upload: &RegistrationUpload) -> PyResult<PasswordFile> {
        require_suite(self.suite(), upload.cipher_suite())?;
        match (&self.setup, upload.inner()) {
            (ServerSetupInner::P384(_), RegistrationUploadInner::P384(upload)) => {
                let password_file =
                    opaque_ke::ServerRegistration::<P384CipherSuite>::finish(upload.clone());
                Ok(PasswordFile::new_p384(password_file))
            }
            (ServerSetupInner::P521(_), RegistrationUploadInner::P521(upload)) => {
                let password_file =
                    opaque_ke::ServerRegistration::<P521CipherSuite>::finish(upload.clone());
                Ok(PasswordFile::new_p521(password_file))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }

    /// Process a client login request.
    fn create_credential_response(
        &self,
        request: &CredentialRequest,
        user_id: &str,
        password_file: &PasswordFile,
    ) -> PyResult<(CredentialResponse, ServerLoginState)> {
        require_suite(self.suite(), request.cipher_suite())?;
        require_suite(self.suite(), password_file.cipher_suite())?;

        let mut rng = rand::thread_rng();
        let context = self.login_context();
        match (&self.setup, request.inner(), password_file.inner()) {
            (
                ServerSetupInner::P384(setup),
                CredentialRequestInner::P384(request),
                PasswordFileInner::P384(password_file),
            ) => {
                let params = opaque_ke::ServerLoginParameters {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                };
                let result = opaque_ke::ServerLogin::start(
                    &mut rng,
                    setup,
                    Some(password_file.clone()),
                    request.clone(),
                    user_id.as_bytes(),
                    params,
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    CredentialResponse::new_p384(result.message),
                    ServerLoginState::new_p384(result.state),
                ))
            }
            (
                ServerSetupInner::P521(setup),
                CredentialRequestInner::P521(request),
                PasswordFileInner::P521(password_file),
            ) => {
                let params = opaque_ke::ServerLoginParameters {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                };
                let result = opaque_ke::ServerLogin::start(
                    &mut rng,
                    setup,
                    Some(password_file.clone()),
                    request.clone(),
                    user_id.as_bytes(),
                    params,
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    CredentialResponse::new_p521(result.message),
                    ServerLoginState::new_p521(result.state),
                ))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }

    /// Complete login and derive session keys.
    fn finish_login(
        &self,
        finalization: &CredentialFinalization,
        state: &mut ServerLoginState,
    ) -> PyResult<SessionKeys> {
        require_suite(self.suite(), finalization.cipher_suite())?;
        state.validate_suite(self.suite())?;
        let inner_state = state
            .take()
            .ok_or_else(|| OpaqueSnakeError::Protocol("State has already been used".to_string()))?;

        let context = self.login_context();
        match (&self.setup, finalization.inner(), inner_state) {
            (
                ServerSetupInner::P384(_),
                CredentialFinalizationInner::P384(finalization),
                ServerLoginStateInner::P384(state),
            ) => {
                let params = opaque_ke::ServerLoginParameters {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                };
                let result = state
                    .finish(finalization.clone(), params)
                    .map_err(|_| OpaqueSnakeError::Authentication)?;
                Ok(SessionKeys::new(
                    self.suite(),
                    result.session_key.to_vec(),
                    None,
                ))
            }
            (
                ServerSetupInner::P521(_),
                CredentialFinalizationInner::P521(finalization),
                ServerLoginStateInner::P521(state),
            ) => {
                let params = opaque_ke::ServerLoginParameters {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                };
                let result = state
                    .finish(finalization.clone(), params)
                    .map_err(|_| OpaqueSnakeError::Authentication)?;
                Ok(SessionKeys::new(
                    self.suite(),
                    result.session_key.to_vec(),
                    None,
                ))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::OpaqueClient;

    fn register(client: &OpaqueClient, server: &OpaqueServer) -> PasswordFile {
        let (request, mut state) = client.start_registration("password").unwrap();
        let response = server
            .create_registration_response(&request, "user")
            .unwrap();
        let registration = client
            .finish_registration(&response, &mut state, "password")
            .unwrap();
        server.finish_registration(&registration.upload()).unwrap()
    }

    fn assert_authentication_error(error: PyErr) {
        Python::with_gil(|py| {
            assert!(error
                .matches(py, py.get_type::<crate::errors::AuthenticationError>())
                .unwrap());
        });
    }

    fn assert_context_mismatch_fails(suite: CipherSuite, override_client: bool) {
        let mut client = OpaqueClient::with_suite(suite);
        let mut server = OpaqueServer::with_suite(suite);
        let password_file = register(&client, &server);
        let (request, mut client_state) = client.start_login("password").unwrap();

        if override_client {
            client.set_context_override(b"different client context".to_vec());
        } else {
            server.set_context_override(b"different server context".to_vec());
        }

        let (response, mut server_state) = server
            .create_credential_response(&request, "user", &password_file)
            .unwrap();
        match client.finish_login(&response, &mut client_state, "password") {
            Err(error) => assert_authentication_error(error),
            Ok(result) => {
                let finalization = result.finalization();
                match server.finish_login(&finalization, &mut server_state) {
                    Err(error) => assert_authentication_error(error),
                    Ok(_) => panic!("mismatched login contexts unexpectedly authenticated"),
                }
            }
        }
    }

    #[test]
    fn different_contexts_fail_for_both_suites_and_peers() {
        for suite in [CipherSuite::P384, CipherSuite::P521] {
            assert_context_mismatch_fails(suite, true);
            assert_context_mismatch_fails(suite, false);
        }
    }

    fn assert_login_fails(
        client: &OpaqueClient,
        server: &OpaqueServer,
        password_file: &PasswordFile,
    ) {
        let (request, mut client_state) = client.start_login("password").unwrap();
        let (response, mut server_state) = server
            .create_credential_response(&request, "user", password_file)
            .unwrap();
        match client.finish_login(&response, &mut client_state, "password") {
            Err(error) => assert_authentication_error(error),
            Ok(result) => {
                let finalization = result.finalization();
                match server.finish_login(&finalization, &mut server_state) {
                    Err(error) => assert_authentication_error(error),
                    Ok(_) => panic!("login unexpectedly succeeded with the wrong KSF"),
                }
            }
        }
    }

    fn assert_login_succeeds(
        client: &OpaqueClient,
        server: &OpaqueServer,
        password_file: &PasswordFile,
    ) {
        let (request, mut client_state) = client.start_login("password").unwrap();
        let (response, mut server_state) = server
            .create_credential_response(&request, "user", password_file)
            .unwrap();
        let result = client
            .finish_login(&response, &mut client_state, "password")
            .unwrap();
        server
            .finish_login(&result.finalization(), &mut server_state)
            .unwrap();
    }

    #[test]
    fn explicit_ksf_is_used_for_registration_and_login() {
        for suite in [CipherSuite::P384, CipherSuite::P521] {
            let params = opaque_ke::argon2::Params::new(8 * 1024, 1, 1, None).unwrap();
            let custom_ksf = opaque_ke::argon2::Argon2::new(
                opaque_ke::argon2::Algorithm::Argon2id,
                opaque_ke::argon2::Version::V0x13,
                params,
            );
            let mut customized_client = OpaqueClient::with_suite(suite);
            customized_client.set_ksf_override(custom_ksf);
            let server = OpaqueServer::with_suite(suite);
            let password_file = register(&customized_client, &server);

            let default_client = OpaqueClient::with_suite(suite);
            assert_login_fails(&default_client, &server, &password_file);
            assert_login_succeeds(&customized_client, &server, &password_file);
        }
    }
}

use pyo3::prelude::*;

use crate::cipher_suite::{
    argon2_profile, extract_suite, CipherSuite, P384CipherSuite, P521CipherSuite,
};
use crate::errors::{require_suite, OpaqueSnakeError};
use crate::messages::{
    ClientLoginState, ClientLoginStateInner, ClientRegistrationState, ClientRegistrationStateInner,
    CredentialFinalization, CredentialRequest, CredentialResponse, CredentialResponseInner,
    LoginResult, RegistrationRequest, RegistrationResponse, RegistrationResponseInner,
    RegistrationResult, RegistrationUpload, SessionKeys,
};

/// Client-side OPAQUE protocol handler for one cipher suite.
#[pyclass(module = "opaque_snake")]
pub struct OpaqueClient {
    suite: CipherSuite,
    #[cfg(test)]
    context_override: Option<Vec<u8>>,
    #[cfg(test)]
    ksf_override: Option<opaque_ke::argon2::Argon2<'static>>,
}

impl OpaqueClient {
    pub(crate) fn with_suite(suite: CipherSuite) -> Self {
        Self {
            suite,
            #[cfg(test)]
            context_override: None,
            #[cfg(test)]
            ksf_override: None,
        }
    }

    fn ksf(&self) -> opaque_ke::argon2::Argon2<'static> {
        #[cfg(test)]
        if let Some(ksf) = &self.ksf_override {
            return ksf.clone();
        }
        argon2_profile()
    }

    fn login_context(&self) -> Vec<u8> {
        #[cfg(test)]
        if let Some(context) = &self.context_override {
            return context.clone();
        }
        self.suite.login_context()
    }

    #[cfg(test)]
    pub(crate) fn set_context_override(&mut self, context: Vec<u8>) {
        self.context_override = Some(context);
    }

    #[cfg(test)]
    pub(crate) fn set_ksf_override(&mut self, ksf: opaque_ke::argon2::Argon2<'static>) {
        self.ksf_override = Some(ksf);
    }
}

#[pymethods]
impl OpaqueClient {
    /// Create a client. The default suite is P-384/SHA-384/3DH/Argon2-v1.
    #[new]
    #[pyo3(signature = (suite=None))]
    fn new(suite: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let suite = match suite {
            Some(value) => extract_suite(value)?,
            None => CipherSuite::default(),
        };
        Ok(Self::with_suite(suite))
    }

    /// Cipher suite used by this client.
    #[getter]
    fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// Begin the registration process.
    pub(crate) fn start_registration(
        &self,
        password: &str,
    ) -> PyResult<(RegistrationRequest, ClientRegistrationState)> {
        let mut rng = rand::thread_rng();
        match self.suite {
            CipherSuite::P384 => {
                let result = opaque_ke::ClientRegistration::<P384CipherSuite>::start(
                    &mut rng,
                    password.as_bytes(),
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    RegistrationRequest::new_p384(result.message),
                    ClientRegistrationState::new_p384(result.state),
                ))
            }
            CipherSuite::P521 => {
                let result = opaque_ke::ClientRegistration::<P521CipherSuite>::start(
                    &mut rng,
                    password.as_bytes(),
                )
                .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    RegistrationRequest::new_p521(result.message),
                    ClientRegistrationState::new_p521(result.state),
                ))
            }
        }
    }

    /// Complete registration with the server's response.
    pub(crate) fn finish_registration(
        &self,
        response: &RegistrationResponse,
        state: &mut ClientRegistrationState,
        password: &str,
    ) -> PyResult<RegistrationResult> {
        require_suite(self.suite, response.cipher_suite())?;
        state.validate_suite(self.suite)?;
        let inner_state = state
            .take()
            .ok_or_else(|| OpaqueSnakeError::Protocol("State has already been used".to_string()))?;

        let mut rng = rand::thread_rng();
        let ksf = self.ksf();
        match (self.suite, response.inner(), inner_state) {
            (
                CipherSuite::P384,
                RegistrationResponseInner::P384(response),
                ClientRegistrationStateInner::P384(state),
            ) => {
                let params = opaque_ke::ClientRegistrationFinishParameters::<P384CipherSuite> {
                    identifiers: Default::default(),
                    ksf: Some(&ksf),
                };
                let result = state
                    .finish(&mut rng, password.as_bytes(), response.clone(), params)
                    .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok(RegistrationResult::new(
                    RegistrationUpload::new_p384(result.message),
                    result.export_key.to_vec(),
                    result.server_s_pk.serialize().to_vec(),
                ))
            }
            (
                CipherSuite::P521,
                RegistrationResponseInner::P521(response),
                ClientRegistrationStateInner::P521(state),
            ) => {
                let params = opaque_ke::ClientRegistrationFinishParameters::<P521CipherSuite> {
                    identifiers: Default::default(),
                    ksf: Some(&ksf),
                };
                let result = state
                    .finish(&mut rng, password.as_bytes(), response.clone(), params)
                    .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok(RegistrationResult::new(
                    RegistrationUpload::new_p521(result.message),
                    result.export_key.to_vec(),
                    result.server_s_pk.serialize().to_vec(),
                ))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }

    /// Begin the login process.
    pub(crate) fn start_login(
        &self,
        password: &str,
    ) -> PyResult<(CredentialRequest, ClientLoginState)> {
        let mut rng = rand::thread_rng();
        match self.suite {
            CipherSuite::P384 => {
                let result =
                    opaque_ke::ClientLogin::<P384CipherSuite>::start(&mut rng, password.as_bytes())
                        .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    CredentialRequest::new_p384(result.message),
                    ClientLoginState::new_p384(result.state),
                ))
            }
            CipherSuite::P521 => {
                let result =
                    opaque_ke::ClientLogin::<P521CipherSuite>::start(&mut rng, password.as_bytes())
                        .map_err(|e| OpaqueSnakeError::Protocol(e.to_string()))?;
                Ok((
                    CredentialRequest::new_p521(result.message),
                    ClientLoginState::new_p521(result.state),
                ))
            }
        }
    }

    /// Complete login with the server's response.
    pub(crate) fn finish_login(
        &self,
        response: &CredentialResponse,
        state: &mut ClientLoginState,
        password: &str,
    ) -> PyResult<LoginResult> {
        require_suite(self.suite, response.cipher_suite())?;
        state.validate_suite(self.suite)?;
        let inner_state = state
            .take()
            .ok_or_else(|| OpaqueSnakeError::Protocol("State has already been used".to_string()))?;

        let mut rng = rand::thread_rng();
        let context = self.login_context();
        let ksf = self.ksf();
        match (self.suite, response.inner(), inner_state) {
            (
                CipherSuite::P384,
                CredentialResponseInner::P384(response),
                ClientLoginStateInner::P384(state),
            ) => {
                let params = opaque_ke::ClientLoginFinishParameters::<P384CipherSuite> {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                    ksf: Some(&ksf),
                };
                let result = state
                    .finish(&mut rng, password.as_bytes(), response.clone(), params)
                    .map_err(|_| OpaqueSnakeError::Authentication)?;
                Ok(LoginResult::new(
                    CredentialFinalization::new_p384(result.message),
                    SessionKeys::new(
                        self.suite,
                        result.session_key.to_vec(),
                        Some(result.export_key.to_vec()),
                    ),
                ))
            }
            (
                CipherSuite::P521,
                CredentialResponseInner::P521(response),
                ClientLoginStateInner::P521(state),
            ) => {
                let params = opaque_ke::ClientLoginFinishParameters::<P521CipherSuite> {
                    context: Some(context.as_slice()),
                    identifiers: Default::default(),
                    ksf: Some(&ksf),
                };
                let result = state
                    .finish(&mut rng, password.as_bytes(), response.clone(), params)
                    .map_err(|_| OpaqueSnakeError::Authentication)?;
                Ok(LoginResult::new(
                    CredentialFinalization::new_p521(result.message),
                    SessionKeys::new(
                        self.suite,
                        result.session_key.to_vec(),
                        Some(result.export_key.to_vec()),
                    ),
                ))
            }
            _ => Err(
                OpaqueSnakeError::Protocol("Inconsistent cipher-suite state".to_string()).into(),
            ),
        }
    }
}

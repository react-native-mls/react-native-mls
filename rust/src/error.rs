/// Errors surfaced to JavaScript as typed exceptions.
///
/// Every variant carries a human readable `message`; JavaScript code can
/// branch on the variant (`MlsError.InvalidInput`, `MlsError.Protocol`, ...)
/// instead of parsing strings.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MlsError {
    /// Bytes passed in could not be decoded, or an argument is out of range.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },

    /// The requested cipher suite is not supported by the crypto provider.
    #[error("unsupported cipher suite: {cipher_suite}")]
    UnsupportedCipherSuite { cipher_suite: u16 },

    /// No group with this id is known to the client.
    #[error("group not found")]
    GroupNotFound,

    /// The serialized client state is corrupt or from an unknown version.
    #[error("invalid client state: {message}")]
    InvalidState { message: String },

    /// The MLS protocol rejected the operation (bad signature, wrong epoch,
    /// unknown member, pending commit, ...).
    #[error("mls protocol error: {message}")]
    Protocol { message: String },

    /// An app callback (proposal approval or credential validation) threw,
    /// or rejected what it was asked about.
    #[error("rejected by app callback: {message}")]
    Rejected { message: String },
}

impl MlsError {
    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }

    pub(crate) fn invalid_state(message: impl Into<String>) -> Self {
        Self::InvalidState {
            message: message.into(),
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for MlsError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Rejected {
            message: format!("callback threw: {}", err.reason),
        }
    }
}

impl From<mls_rs_crypto_rustcrypto::x509::X509Error> for MlsError {
    fn from(err: mls_rs_crypto_rustcrypto::x509::X509Error) -> Self {
        Self::invalid_input(format!("x509: {err}"))
    }
}

/// Lets app-callback errors pass through mls-rs (MlsRules and
/// IdentityProvider errors).
impl mls_rs_core::error::IntoAnyError for MlsError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}

impl From<mls_rs::error::MlsError> for MlsError {
    fn from(err: mls_rs::error::MlsError) -> Self {
        // Our own errors (from app callbacks) come back wrapped by mls-rs.
        if let mls_rs::error::MlsError::MlsRulesError(inner)
        | mls_rs::error::MlsError::IdentityProviderError(inner) = &err
        {
            if let Some(MlsError::Rejected { message }) =
                inner.inner_dyn_error().downcast_ref::<MlsError>()
            {
                return Self::Rejected {
                    message: message.clone(),
                };
            }
        }
        Self::Protocol {
            message: err.to_string(),
        }
    }
}

impl From<mls_rs_codec::Error> for MlsError {
    fn from(err: mls_rs_codec::Error) -> Self {
        Self::invalid_input(err.to_string())
    }
}

/// Error type of the in-process storage providers. They cannot fail in
/// practice, but mls-rs requires an error type.
#[derive(Debug, thiserror::Error)]
#[error("storage error: {0}")]
pub struct StorageError(pub(crate) String);

impl mls_rs_core::error::IntoAnyError for StorageError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}

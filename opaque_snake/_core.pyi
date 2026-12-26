"""Type stubs for the opaque-snake Rust extension module."""

from typing import ClassVar, Optional, Union

# Exceptions
class OpaqueError(Exception):
    """Base exception for OPAQUE protocol errors."""
    ...

class ProtocolError(OpaqueError):
    """Error in the protocol flow, suite mismatch, or invalid state."""
    ...

class AuthenticationError(OpaqueError):
    """Authentication failed (wrong password, context, or tampered message)."""
    ...

class SerializationError(OpaqueError):
    """Invalid envelope, encoding, message kind, or cipher suite."""
    ...

# Cipher suites
class CipherSuite:
    """Supported cipher-suite identifiers."""

    P384_SHA384_3DH_ARGON2_V1: ClassVar["CipherSuite"]
    P521_SHA512_3DH_ARGON2_V1: ClassVar["CipherSuite"]

    @property
    def value(self) -> str:
        """Canonical string identifier."""
        ...

    def __str__(self) -> str: ...
    def __int__(self) -> int: ...
    def __hash__(self) -> int: ...

    @staticmethod
    def from_value(value: str) -> "CipherSuite":
        """Construct a suite from its canonical string identifier."""
        ...

SuiteLike = Union[CipherSuite, str]

# Message types
class RegistrationRequest:
    """Client's initial registration message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes:
        """Serialize to a versioned, suite-identified envelope."""
        ...

    @staticmethod
    def from_bytes(data: bytes) -> "RegistrationRequest":
        """Strictly deserialize a versioned envelope."""
        ...

class RegistrationResponse:
    """Server's registration response message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes: ...

    @staticmethod
    def from_bytes(data: bytes) -> "RegistrationResponse": ...

class RegistrationUpload:
    """Client's final registration message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes: ...

    @staticmethod
    def from_bytes(data: bytes) -> "RegistrationUpload": ...

class CredentialRequest:
    """Client's initial login message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes: ...

    @staticmethod
    def from_bytes(data: bytes) -> "CredentialRequest": ...

class CredentialResponse:
    """Server's login response message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes: ...

    @staticmethod
    def from_bytes(data: bytes) -> "CredentialResponse": ...

class CredentialFinalization:
    """Client's final login message."""
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes: ...

    @staticmethod
    def from_bytes(data: bytes) -> "CredentialFinalization": ...

# Stored types
class PasswordFile:
    """Stored credential for a registered user.

    This must be stored securely on the server. It contains no
    information that would allow recovering the user's password.
    """
    @property
    def suite(self) -> CipherSuite: ...
    def to_bytes(self) -> bytes:
        """Serialize to a versioned, suite-identified envelope."""
        ...

    @staticmethod
    def from_bytes(data: bytes) -> "PasswordFile":
        """Strictly deserialize a versioned envelope."""
        ...

# Result types
class SessionKeys:
    """Keys derived from a successful authentication."""
    @property
    def suite(self) -> CipherSuite: ...

    @property
    def session_key(self) -> bytes:
        """48-byte P-384 or 64-byte P-521 shared session key."""
        ...

    @property
    def export_key(self) -> Optional[bytes]:
        """48-byte P-384 or 64-byte P-521 export key; client-side only."""
        ...

class RegistrationResult:
    """Result of completing client registration."""
    @property
    def suite(self) -> CipherSuite: ...

    @property
    def upload(self) -> RegistrationUpload:
        """Message to send to server to complete registration."""
        ...

    @property
    def export_key(self) -> bytes:
        """Export key tied to this specific registration."""
        ...

    @property
    def server_s_pk(self) -> bytes:
        """Compressed server public key: 49 bytes for P-384, 67 for P-521."""
        ...

class LoginResult:
    """Result of completing client login."""
    @property
    def suite(self) -> CipherSuite: ...

    @property
    def finalization(self) -> CredentialFinalization:
        """Message to send to server to complete login."""
        ...

    @property
    def session_keys(self) -> SessionKeys:
        """Derived session keys."""
        ...

# State types (opaque, single-use, and not serializable)
class ClientRegistrationState:
    """Single-use, non-serializable client registration state.

    Finish attempts consume state after validation; suite mismatches do not.
    """
    @property
    def suite(self) -> CipherSuite: ...

class ClientLoginState:
    """Single-use, non-serializable client login state.

    Success and authentication failure consume state; suite mismatches do not.
    """
    @property
    def suite(self) -> CipherSuite: ...

class ServerLoginState:
    """Single-use, non-serializable server login state.

    Success and authentication failure consume state; suite mismatches do not.
    """
    @property
    def suite(self) -> CipherSuite: ...

# Core classes
class OpaqueServer:
    """Server-side OPAQUE protocol handler for one cipher suite."""

    def __init__(self, suite: Optional[SuiteLike] = None) -> None:
        """Create a new setup; the default suite is P-384."""
        ...

    @staticmethod
    def from_bytes(data: bytes) -> "OpaqueServer":
        """Restore a setup from a strict, suite-identified envelope."""
        ...

    @property
    def suite(self) -> CipherSuite: ...

    def export_setup(self) -> bytes:
        """Serialize the secret server setup for persistent storage."""
        ...

    def create_registration_response(
        self,
        request: RegistrationRequest,
        user_id: str,
    ) -> RegistrationResponse:
        """Process a client registration request."""
        ...

    def finish_registration(self, upload: RegistrationUpload) -> PasswordFile:
        """Complete registration and create a password file."""
        ...

    def create_credential_response(
        self,
        request: CredentialRequest,
        user_id: str,
        password_file: PasswordFile,
    ) -> tuple[CredentialResponse, ServerLoginState]:
        """Process a client login request."""
        ...

    def finish_login(
        self,
        finalization: CredentialFinalization,
        state: ServerLoginState,
    ) -> SessionKeys:
        """Complete login and derive session keys."""
        ...

class OpaqueClient:
    """Client-side OPAQUE protocol handler for one cipher suite."""

    def __init__(self, suite: Optional[SuiteLike] = None) -> None:
        """Create a client; the default suite is P-384."""
        ...

    @property
    def suite(self) -> CipherSuite: ...

    def start_registration(
        self,
        password: str,
    ) -> tuple[RegistrationRequest, ClientRegistrationState]:
        """Begin the registration process."""
        ...

    def finish_registration(
        self,
        response: RegistrationResponse,
        state: ClientRegistrationState,
        password: str,
    ) -> RegistrationResult:
        """Complete registration with the server's response."""
        ...

    def start_login(
        self,
        password: str,
    ) -> tuple[CredentialRequest, ClientLoginState]:
        """Begin the login process."""
        ...

    def finish_login(
        self,
        response: CredentialResponse,
        state: ClientLoginState,
        password: str,
    ) -> LoginResult:
        """Complete login with the server's response."""
        ...

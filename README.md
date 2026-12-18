# opaque-snake

Python bindings for the OPAQUE password-authenticated key exchange protocol.

OPAQUE is an asymmetric password-authenticated key exchange (aPAKE) protocol that enables secure password-based authentication without exposing plaintext credentials to the server. This library wraps the Rust [opaque-ke](https://github.com/facebook/opaque-ke) implementation.

The cipher suite uses NIST P-384 for the OPRF and 3DH key exchange, SHA-384, and Argon2 for key stretching. Export keys and session keys are 48 bytes long.

> **Breaking change from Ristretto255:** P-384 is not wire- or storage-compatible with the previous Ristretto255/SHA-512 suite. Existing server setups, password files, protocol messages, and in-flight client/server states cannot be reused. Create a new server setup and re-register each user, or run both suites during a planned migration. Export keys also change, so data encrypted with an old export key must be decrypted and re-encrypted before the old credentials are discarded.

## Quick Start

### Registration

```python
from opaque_snake import OpaqueServer, OpaqueClient

# Server setup (do this once, persist the setup)
server = OpaqueServer()
setup_bytes = server.export_setup()  # Save this securely

# Client registration
client = OpaqueClient()
request, state = client.start_registration("password123")

# Server processes registration
response = server.create_registration_response(request, "user@example.com")

# Client completes registration
result = client.finish_registration(response, state, "password123")

# Client gets an export key for client-side encryption
export_key = result.export_key  # 48 bytes, derived from password

# Server stores the password file
password_file = server.finish_registration(result.upload)
# Save password_file.to_bytes() in your database
```

### Login

```python
from opaque_snake import OpaqueServer, OpaqueClient, PasswordFile

# Restore server from saved setup
server = OpaqueServer(saved_setup_bytes)

# Client starts login
client = OpaqueClient()
request, state = client.start_login("password123")

# Server processes login (load password file from database)
password_file = PasswordFile.from_bytes(saved_password_file_bytes)
response, server_state = server.create_credential_response(
    request, "user@example.com", password_file
)

# Client completes login
result = client.finish_login(response, state, "password123")

# Server verifies and gets session keys
server_keys = server.finish_login(result.finalization, server_state)

# Both parties now have matching session keys
assert result.session_keys.session_key == server_keys.session_key

# Client can also retrieve the export key (same as during registration)
export_key = result.session_keys.export_key  # 48 bytes
```

### Export Keys

Export keys are derived deterministically from the user's password and can be used for client-side encryption. The server never sees this key.

```python
# During registration, save encrypted data using the export key
from opaque_snake import OpaqueServer, OpaqueClient

server = OpaqueServer()
client = OpaqueClient()

# Registration
req, state = client.start_registration("password123")
resp = server.create_registration_response(req, "user@example.com")
result = client.finish_registration(resp, state, "password123")
password_file = server.finish_registration(result.upload)

# Use export_key to encrypt user data client-side
export_key = result.export_key  # 48 bytes
# encrypted_data = encrypt(user_secret_data, export_key)
# Store encrypted_data on server - server cannot decrypt it

# During login, recover the same export key
req, state = client.start_login("password123")
resp, server_state = server.create_credential_response(req, "user@example.com", password_file)
result = client.finish_login(resp, state, "password123")
server.finish_login(result.finalization, server_state)

# Same export key is recovered
export_key = result.session_keys.export_key
# user_secret_data = decrypt(encrypted_data, export_key)
```

## Features

- Secure password-authenticated key exchange (RFC 9807)
- No password transmitted to server - uses OPRF
- Resistant to pre-computation attacks
- Export keys for additional key derivation
- Session keys for encrypted communication

## License

MIT OR Apache-2.0

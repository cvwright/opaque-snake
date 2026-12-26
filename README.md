# opaque-snake

Python bindings for the OPAQUE password-authenticated key exchange protocol.

OPAQUE is an asymmetric password-authenticated key exchange (aPAKE) protocol that enables secure password-based authentication without exposing plaintext credentials to the server. This library wraps the Rust [opaque-ke](https://github.com/facebook/opaque-ke) implementation.

## Cipher suites

New clients and servers default to P-384. Two suites are available:

| Suite | OPRF and 3DH group | Hash | Session/export key | Compressed public key |
|---|---|---|---|---|
| `CipherSuite.P384_SHA384_3DH_ARGON2_V1` | NIST P-384 | SHA-384 | 48 bytes | 49 bytes |
| `CipherSuite.P521_SHA512_3DH_ARGON2_V1` | NIST P-521 | SHA-512 | 64 bytes | 67 bytes |

Both use TripleDH and the explicit Argon2id version-1 profile documented in [the multi-suite design](docs/multi-suite-design.md).

```python
from opaque_snake import CipherSuite, OpaqueClient, OpaqueServer

suite = CipherSuite.P521_SHA512_3DH_ARGON2_V1
client = OpaqueClient(suite)
server = OpaqueServer(suite)
```

A client, server, credential, and all in-flight states must use the same suite. The library checks this at every operation and binds the suite identity into the login transcript. It does not negotiate suites automatically. Supporting both suites simultaneously requires separate server setups and application-level routing; a suite ID in a message must not be used as the server's sole policy decision.

States are single-use and not serializable. Successful finish operations and authentication failures consume state; suite-mismatch validation happens first and does not consume it. `CipherSuite` members are hashable and compare equal to their integer IDs, so either form can be used as an application routing key.

## Versioned serialization

Protocol messages, password files, and exported server setups use strict versioned envelopes containing the framing version, object kind, suite ID, and payload length. Deserialization rejects unknown versions or suites, wrong object kinds, truncation, incorrect lengths, trailing bytes, and non-canonical encodings.

```python
from opaque_snake import OpaqueClient, RegistrationRequest

client = OpaqueClient()
request, _ = client.start_registration("password123")
wire_bytes = request.to_bytes()
received_request = RegistrationRequest.from_bytes(wire_bytes)
assert received_request.suite == request.suite
```

Raw session keys, export keys, and public-key bytes are not enveloped. The envelopes and canonical login context are opaque-snake-specific; another implementation must understand them or reproduce them out of band.

> **Breaking format change:** Versioned envelopes replace all previous raw serializations. Legacy Ristretto255 data and raw P-384 data are not accepted. Existing server setups, password files, and protocol messages cannot be restored by the new decoders. Create new suite-specific setups and re-register each user, following the export-key migration procedure below.

## Quick Start

### Registration

```python
from opaque_snake import OpaqueServer, OpaqueClient

# Server setup (do this once per suite, persist it securely)
server = OpaqueServer()  # Default: P-384
setup_bytes = server.export_setup()  # Save this secretly

# Client registration; the client must use the server's suite
client = OpaqueClient()
request, state = client.start_registration("password123")

# Server processes registration
response = server.create_registration_response(request, "user@example.com")

# Client completes registration
result = client.finish_registration(response, state, "password123")

# Export key for client-side encryption (48 bytes with default P-384)
# This key is tied to this specific registration.
export_key = result.export_key

# Server stores the password file
password_file = server.finish_registration(result.upload)
# Save password_file.to_bytes() in your database
```

### Login

```python
from opaque_snake import OpaqueServer, OpaqueClient, PasswordFile

# Restore the server; the envelope determines its suite
server = OpaqueServer.from_bytes(saved_setup_bytes)

# Use a client configured for the same suite as the credential
client = OpaqueClient(server.suite)
request, state = client.start_login("password123")

# Server processes login (load the password file from your database)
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

# Login against the same registration recovers the same export key
export_key = result.session_keys.export_key
```

## Export Keys

Export keys can be used for client-side encryption. The server never sees the key. A successful login against the **same registration** recovers the same export key; the key is not determined by the password alone.

Re-registering—even with the same password, user ID, server setup, and cipher suite—creates a different export key because registration uses per-credential OPRF output and a randomly generated envelope nonce.

```python
# During registration, encrypt data with result.export_key
# encrypted_data = encrypt(user_secret_data, result.export_key)

# During login against that same registration, recover the key
# user_secret_data = decrypt(encrypted_data, result.session_keys.export_key)
```

### Migrating encrypted data

Run the old and new versions side by side during migration:

1. Authenticate with the old version against the original server setup and password file.
2. Recover the old export key and decrypt the affected data.
3. Create a new suite-specific setup and register the user with the new version.
4. Re-encrypt with the new export key and verify the decrypted result.
5. Only then retire the old credential, setup, and encrypted data.

Do not discard the old credentials before this process is complete.

## Features

- Secure password-authenticated key exchange (RFC 9807)
- P-384 and P-521 cipher suites with explicit identifiers
- Strict versioned message and storage envelopes
- Suite-consistency checks and login transcript binding
- No password transmitted to the server; uses OPRF
- Resistant to pre-computation attacks
- Export keys for additional key derivation
- Session keys for encrypted communication

## License

MIT OR Apache-2.0

# Versioned Cipher-Suite Envelopes and P-521 Support

- **Status:** Implemented on `opencode/p384-cipher-suite`; local verification and review complete
- **Date:** 2026-12-18
- **Related PR:** https://github.com/cvwright/opaque-snake/pull/1

## 1. Context and goals

The current bindings hard-code one Rust `CipherSuite` throughout the client,
server, messages, and state objects. Their `to_bytes`/`from_bytes` methods expose
raw `opaque-ke` serializations. Those parsers do not consistently require the
entire input to be consumed, so valid objects with trailing bytes can be
accepted.

This design proposes a clean break that:

1. Adds strict, self-describing serialization for protocol messages and
   persistent objects.
2. Supports P-384 and P-521 through explicit cipher-suite identifiers.
3. Rejects cross-suite and cross-message-type confusion.
4. Binds the framework version and suite identity into the login transcript.
5. Rejects all legacy/raw encodings rather than trying to auto-detect them.

The default for newly created clients and servers remains P-384.

### Non-goals

- Automatic cipher-suite negotiation or discovery.
- Reading legacy Ristretto255 records or any current raw P-384 records.
- Wrapping raw session keys, export keys, or public-key bytes in envelopes.
- Making stored envelopes encrypted or authenticated; existing storage security
  requirements remain unchanged.
- Supporting every possible `opaque-ke` cipher suite or runtime-configurable
  KSF parameters in the initial implementation.

## 2. Separate framework and suite versions

Two independent versioning domains are required:

- **Framing version** controls the outer envelope: magic, field widths, object
  kinds, and decoding rules.
- **Suite version** controls the cryptographic configuration and its payload
  semantics.

Adding P-521 must not require a framing change. A framing change must not
silently change cryptographic behavior.

A suite ID identifies the **complete suite**, not merely a curve: OPRF group,
key-exchange group and algorithm, hash, KSF algorithm and parameters, and
suite-specific serialization behavior. An incompatible change to any of these
requires a new suite ID and canonical name. IDs must never be reused.

The identifiers defined here are opaque-snake identifiers, not claims of
IETF/RFC registry assignment.

## 3. Initial suite registry

| Numeric ID | Canonical name | OPRF | Key exchange | Hash | Session/export key | Compressed point |
|---|---|---|---|---|---|---|
| `0x0001` | `p384-sha384-3dh-argon2-v1` | `p384::NistP384` | `TripleDh<NistP384, Sha384>` | SHA-384 | 48 bytes | 49 bytes |
| `0x0002` | `p521-sha512-3dh-argon2-v1` | `p521::NistP521` | `TripleDh<NistP521, Sha512>` | SHA-512 | 64 bytes | 67 bytes |

`0x0000` is reserved. All unassigned IDs are rejected. P-384 is the default only
for newly created objects; deserialization always uses the suite in the
envelope.

### Fixed Argon2 profile for suite version 1

Both initial suites use the profile currently obtained from
`opaque-ke 4.1.0-pre.1` and `argon2 0.5.3` defaults:

- Argon2id, version `0x13` (version 1.3).
- Memory cost `19,456 KiB` (19 MiB).
- Time cost `2`.
- Parallelism `1`.
- The salt and output-length behavior currently implemented by `opaque-ke`.

These parameters are the intended OWASP minimum floor for suite v1, not a
per-installation default. The implementation constructs them explicitly and
uses test vectors rather than relying on dependency defaults. A dependency
upgrade must not silently change a released suite. Raising the floor or changing
any other parameter requires a new suite ID/version and re-registration.

P-521 uses SHA-512; there is no SHA-521.

## 4. Envelope format, version 1

All multi-byte integers are unsigned and big-endian.

| Offset | Size | Field | Value/meaning |
|---:|---:|---|---|
| 0 | 2 | Magic | ASCII `OS` (`4f 53`) |
| 2 | 1 | Framing version | `0x01` |
| 3 | 1 | Object kind | Registry below |
| 4 | 2 | Suite ID | Registry above |
| 6 | 4 | Payload length | Bytes following the 10-byte header |
| 10 | variable | Payload | Raw `opaque-ke` serialization for the identified kind and suite |

There are no flags or ignored extension fields in version 1. Future optional
behavior requires a new framing version rather than silently ignoring unknown
fields.

### Object-kind registry

| Kind | Object |
|---:|---|
| `0x00` | Reserved |
| `0x01` | `RegistrationRequest` |
| `0x02` | `RegistrationResponse` |
| `0x03` | `RegistrationUpload` |
| `0x04` | `CredentialRequest` |
| `0x05` | `CredentialResponse` |
| `0x06` | `CredentialFinalization` |
| `0x07` | `PasswordFile` |
| `0x08` | Exported `ServerSetup` |

All other kind values are rejected.

### Objects that remain raw

The following values do not get envelopes:

- Session keys.
- Export keys.
- `RegistrationResult.server_s_pk` and other raw public-key outputs.

Their interpretation comes from the containing result/client/server suite.
Adding framing bytes to key material would change its length and break existing
KDF and encryption use cases.

Client and server state objects remain opaque and non-serializable.

## 5. Strict decoding rules

A decoder must perform all of the following, in order:

1. Require at least the 10-byte header.
2. Require exact magic and a supported framing version.
3. Require a known object kind. A typed API such as
   `RegistrationRequest.from_bytes` must also require its expected kind.
4. Require a known, non-reserved suite ID.
5. Check the payload length with overflow-safe arithmetic and require
   `input.len() == HEADER_LEN + payload_length` exactly.
6. Require the payload length to equal the fixed serialized length for that
   suite and kind. Do not allocate based on an untrusted length before these
   checks.
7. Dispatch to the selected suite's `opaque-ke` deserializer.
8. Re-serialize the resulting object and require byte-for-byte equality with
   the original envelope. This rejects trailing data and non-canonical payload
   encodings even if a downstream parser consumes only a prefix.

There is no fallback to raw `opaque-ke` parsing. Unknown versions and suites
are errors, not hints to try another parser.

This directly addresses the trailing-byte review finding. Suite IDs are not a
substitute for exact length checks.

## 6. Suite selection and transcript binding

### Routing is not negotiation

The envelope's suite ID selects a parser; it must never select a server's
cryptographic policy by itself. The application selects the server setup and
password record independently, using its own authenticated configuration and
user-routing logic. The library then requires the parsed object, local setup,
password file, and state to have compatible suites.

A client must be configured with the suite associated with its credential.
Suite discovery, if needed, must use trusted/authenticated application metadata.
The library will not implement trial-and-error downgrade negotiation.

A `ServerSetup` is suite-specific. Supporting both suites simultaneously
therefore requires separate server instances/setups and application routing;
one setup cannot be used with both suites.

### Canonical login context

`opaque-ke` supports application context in `ClientLoginFinishParameters` and
`ServerLoginParameters`. Both peers must derive the same context from their
**local** framing version and suite, never from an untrusted received header:

```text
context =
    b"opaque-snake-login-context\x00"
    || u8(framing_version)
    || u16_be(suite_id)
    || u16_be(len(canonical_suite_name))
    || canonical_suite_name
```

The client login finish, server login start, and server login finish must all
supply this context. The suite registry already fixes the KSF parameters, so
those parameters are represented by the suite ID/name.

The context authenticates the agreed framework/suite configuration in the login
transcript. Header parsing, exact decoding, object-kind checks, and runtime
suite-consistency checks remain necessary; the context does not replace them.
A modified header or mismatched local configuration must fail parsing, the
consistency checks, or authentication.

This design does not add a new registration transcript binding. Existing
registration-channel and deployment assumptions remain unchanged.

## 7. Proposed Python API

```python
from opaque_snake import (
    CipherSuite,
    OpaqueClient,
    OpaqueServer,
    PasswordFile,
    RegistrationRequest,
)

# New objects: P-384 is the default.
client = OpaqueClient(CipherSuite.P384_SHA384_3DH_ARGON2_V1)
server = OpaqueServer(CipherSuite.P384_SHA384_3DH_ARGON2_V1)

# Equivalent default construction:
client = OpaqueClient()
server = OpaqueServer()

# Restore persistent state; the envelope determines the suite.
server = OpaqueServer.from_bytes(server.export_setup())

# Messages and password files similarly self-identify their suite.
request, state = client.start_registration("password123")
received = RegistrationRequest.from_bytes(request.to_bytes())
assert received.suite == CipherSuite.P384_SHA384_3DH_ARGON2_V1

password_file = PasswordFile.from_bytes(saved_password_file_bytes)
assert password_file.suite == server.suite
```

Public behavior:

- `CipherSuite` is a native enum exposing canonical names through `.value` and
  `str(member)`; constructors also accept those canonical strings.
- `OpaqueClient(suite=DEFAULT)` and `OpaqueServer(suite=DEFAULT)` create new
  objects.
- `OpaqueServer.from_bytes(data)` replaces the current raw `setup_bytes`
  restoration path.
- Message, password-file, state, and relevant result objects expose a read-only
  `.suite` property. Suite members compare only with native members and exact
  Python integers, and hash consistently with those IDs for application routing;
  arbitrary `__index__` objects are not accepted.
- States are single-use and not serializable. Success and authentication failure
  consume state; suite-mismatch validation happens first and does not consume it.
- `from_bytes` auto-detects the suite but always verifies the expected object
  kind.
- Unknown constructor strings are rejected with `ValueError`.
- Type stubs and documentation describe key lengths as suite-dependent rather
  than universally 48 bytes.

Every client/server operation must validate suite compatibility **before**
consuming single-use state. Examples:

- Client registration finish: client, response, and state suites match.
- Server registration start/finish: server, request/upload, and setup suites
  match.
- Server credential start: server, request, password file, and setup suites
  match.
- Client/server login finish: finalization/response, state, and local suite
  match.

Recommended error mapping:

- Malformed envelopes, unknown IDs, and wrong kinds: `SerializationError`.
- Valid objects passed to an incompatible operation: `ProtocolError`.
- Suite/context mismatch discovered during login authentication:
  `AuthenticationError`.

## 8. Rust implementation shape

1. **`cipher_suite.rs`**
   - Define separate P-384 and P-521 suite types.
   - Define the numeric/canonical suite registry and context encoding.
   - Construct the Argon2 profile explicitly.
2. **New `envelope.rs`**
   - Implement the header, object-kind registry, strict decoder, and canonical
     re-encoding check.
3. **`messages.rs`**
   - Replace fixed `DefaultCipherSuite` aliases with enum-backed P-384/P-521
     payloads for messages, password files, and states.
   - Use macros or shared helpers to avoid divergent duplicate implementations.
4. **`client.rs` and `server.rs`**
   - Dispatch operations by the local enum variant.
   - Perform all suite-consistency checks before calling `opaque-ke` or taking
     state.
5. **Dependencies and exports**
   - Add `p521 0.13.3` with `hash2curve` and `voprf`, retaining the corresponding
     P-384 features.
   - Export the Python suite enum and update `lib.rs`, `__init__.py`, and
     `_core.pyi`.

Enum dispatch is preferred over trait objects because the current `opaque-ke`
types are statically generic over the suite.

## 9. Migration and interoperability

### Clean-break migration

No raw setup, password file, or protocol message is accepted by the new
decoders. Migration requires running the old version separately while the new
version is introduced:

1. Authenticate against the original server setup and password file using the
   old version.
2. Recover the original export key and decrypt affected data.
3. Create a new suite-specific server setup and register the user under the new
   version.
4. Re-encrypt with the new export key and verify the result.
5. Only then retire the old record and setup.

Re-registering with the same password, user ID, and suite does **not** recreate
the old export key. The derivation includes per-credential OPRF output and a
randomly generated envelope nonce. This documentation must also correct the
misleading test comment identified in review.

A suite ID does not identify a particular server setup. Applications must still
avoid mixing password files and setups from different deployments.

### Interoperability impact

The envelopes and login context are opaque-snake-specific. Another
implementation must either understand both or strip/construct the envelope and
use the same suite and canonical login context out of band. Raw payload
compatibility alone is not sufficient for login interoperability.

Stored envelopes are not signatures or MACs. Server setups still contain private
key material and require secret storage; password-file integrity remains the
application's responsibility.

## 10. Verification plan

### Functional tests for both suites

- Round-trip every message kind, password file, and server setup.
- Complete registration and login with **every** message serialized and
  deserialized between peers.
- Restore server setup and password file before login.
- Verify matching session keys and registration/login export keys.
- Verify P-384 48-byte keys/49-byte compressed points and P-521 64-byte
  keys/67-byte compressed points.
- Verify wrong passwords fail for both suites.

### Strict decoder tests

- Bad magic, short header, unsupported framing version, unknown/reserved suite,
  unknown kind, and wrong kind for the typed `from_bytes` method.
- Truncation, trailing bytes, incorrect payload length, and non-canonical
  payload encoding.
- Raw legacy Ristretto255 and raw P-384 inputs rejected without fallback.
- Fuzz the envelope decoder for panics, excessive allocation, and parser
  differentials.

### Suite-separation tests

- Every cross-suite client/server/message/state/setup/password-file combination
  is rejected at the appropriate API boundary.
- Mismatches are rejected before single-use state is consumed.
- Modified suite IDs, kinds, versions, and lengths cannot produce a successful
  login.
- Different canonical login contexts produce authentication failure rather than
  matching session keys.

### Regression and CI tests

- Fixed vectors lock the Argon2 profile, canonical context encoding, and suite
  registry.
- Fixed v1 server-setup and password-file fixtures for both suites verify login
  and known export keys, providing an independent compatibility check when
  cryptographic dependencies are updated.
- Test-only context overrides verify that same-suite peers with different
  contexts fail authentication in both directions for both suites.
- A test-only non-default Argon2 profile verifies that registration and login
  both honor the explicit KSF; default-peer login must fail against a record
  created with the alternate profile.
- Track `Cargo.lock` and use `--locked` for tests and wheel builds so compatible
  dependency updates cannot silently change a released suite.
- Run Rust tests and Python pytest in pull-request CI; wheel building alone is
  not sufficient.
- Build the native Linux wheel and upload it immediately after building, before
  any test dependencies are installed.
- Download that original artifact in a separate test job, install and test it in
  an isolated environment, and give the test job no upload step.
- Make release depend on both jobs so it publishes the original tested artifact,
  not a file that test code could modify. Pin actions to commit SHAs, disable
  persisted checkout credentials, and use PyPI trusted publishing.

## 11. Implementation sequence and PR scope

1. Approve this design and freeze the initial numeric registries and canonical
   context encoding.
2. Implement the envelope codec and strict decoding tests.
3. Refactor to enum-based P-384/P-521 dispatch.
4. Add the Python API, consistency checks, and login context binding.
5. Add full functional, negative, and cross-suite tests.
6. Update README, stubs, migration guidance, and CI.
7. Obtain a fresh security-focused review.

PR #1 is still open. The preferred landing path is to re-scope that PR before it
merges, avoiding an intermediate raw P-384 format on `main`. If the work is
split for reviewability, the strict trailing-byte fix should remain an
independent, testable commit.

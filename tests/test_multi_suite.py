"""End-to-end and negative tests for versioned multi-suite envelopes."""

import copy
import pickle

import pytest

from opaque_snake import (
    AuthenticationError,
    CipherSuite,
    ClientLoginState,
    ClientRegistrationState,
    CredentialFinalization,
    CredentialRequest,
    CredentialResponse,
    LoginResult,
    OpaqueClient,
    OpaqueServer,
    PasswordFile,
    ProtocolError,
    RegistrationRequest,
    RegistrationResponse,
    RegistrationResult,
    RegistrationUpload,
    SerializationError,
    ServerLoginState,
    SessionKeys,
)

P384 = CipherSuite.P384_SHA384_3DH_ARGON2_V1
P521 = CipherSuite.P521_SHA512_3DH_ARGON2_V1

SUITE_CASES = [
    pytest.param(P384, 48, 49, 155, id="p384"),
    pytest.param(P521, 64, 67, 207, id="p521"),
]


def roundtrip(cls, obj, artifacts=None):
    """Round-trip one object and require byte-for-byte canonical encoding."""
    data = obj.to_bytes()
    if artifacts is not None:
        artifacts.append((cls, data))
    restored = cls.from_bytes(data)
    assert restored.to_bytes() == data
    return restored


def register(
    client, server, suite, password="password", user="user", serialize=True, artifacts=None
):
    """Register and assert suite consistency at every object boundary."""
    request, state = client.start_registration(password)
    assert request.suite == suite
    assert state.suite == suite
    if serialize:
        request = roundtrip(RegistrationRequest, request, artifacts)

    response = server.create_registration_response(request, user)
    assert response.suite == suite
    if serialize:
        response = roundtrip(RegistrationResponse, response, artifacts)

    result = client.finish_registration(response, state, password)
    assert result.suite == suite
    assert result.upload.suite == suite
    upload = result.upload
    if serialize:
        upload = roundtrip(RegistrationUpload, upload, artifacts)

    password_file = server.finish_registration(upload)
    assert password_file.suite == suite
    if serialize:
        password_file = roundtrip(PasswordFile, password_file, artifacts)
    return result, password_file


def login(
    client, server, suite, password_file, password="password", user="user", artifacts=None
):
    """Log in with every wire message serialized between peers."""
    request, state = client.start_login(password)
    assert request.suite == suite
    assert state.suite == suite
    request = roundtrip(CredentialRequest, request, artifacts)

    response, server_state = server.create_credential_response(
        request, user, password_file
    )
    assert response.suite == suite
    assert server_state.suite == suite
    response = roundtrip(CredentialResponse, response, artifacts)

    result = client.finish_login(response, state, password)
    assert result.suite == suite
    assert result.finalization.suite == suite
    assert result.session_keys.suite == suite
    finalization = roundtrip(CredentialFinalization, result.finalization, artifacts)

    server_keys = server.finish_login(finalization, server_state)
    assert server_keys.suite == suite
    return result, server_keys


def test_suite_registry_defaults_and_string_constructors():
    assert OpaqueClient().suite == P384
    assert OpaqueServer().suite == P384

    for suite, suite_id, name in (
        (P384, 1, "p384-sha384-3dh-argon2-v1"),
        (P521, 2, "p521-sha512-3dh-argon2-v1"),
    ):
        assert int(suite) == suite_id
        assert suite.value == name
        assert str(suite) == name
        assert CipherSuite.from_value(name) == suite
        assert OpaqueClient(suite).suite == suite
        assert OpaqueServer(suite).suite == suite
        assert OpaqueClient(name).suite == suite
        assert OpaqueServer(name).suite == suite

    routing = {P384: "p384", P521: "p521"}
    assert P384 == 1 and 1 == P384
    assert P521 == 2 and 2 == P521
    assert routing[1] == "p384"
    assert routing[2] == "p521"
    assert len({P384, 1, P521, 2}) == 2

    class IndexOnly:
        def __index__(self):
            return 1

        def __hash__(self):
            return 42

    index_only = IndexOnly()
    assert P384 != index_only
    assert index_only != P384
    assert index_only not in routing

    with pytest.raises(ValueError):
        CipherSuite.from_value("unknown")
    with pytest.raises(ValueError):
        OpaqueClient("unknown")
    with pytest.raises(ValueError):
        OpaqueServer("unknown")


@pytest.mark.parametrize("suite", [P384, P521], ids=["p384", "p521"])
def test_suite_copy_and_pickle_preserve_identity(suite):
    assert copy.copy(suite) is suite
    assert copy.deepcopy(suite) is suite

    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        payload = pickle.dumps(suite, protocol=protocol)
        assert pickle.loads(payload) is suite


@pytest.mark.parametrize(
    "cls",
    [
        CipherSuite,
        OpaqueClient,
        OpaqueServer,
        RegistrationRequest,
        RegistrationResponse,
        RegistrationUpload,
        CredentialRequest,
        CredentialResponse,
        CredentialFinalization,
        PasswordFile,
        ClientRegistrationState,
        ClientLoginState,
        ServerLoginState,
        SessionKeys,
        RegistrationResult,
        LoginResult,
    ],
    ids=lambda cls: cls.__name__,
)
def test_native_classes_use_public_module(cls):
    assert cls.__module__ == "opaque_snake"


def test_stateful_native_objects_remain_unpicklable():
    client = OpaqueClient()
    server = OpaqueServer()
    registration, password_file = register(client, server, P384)
    login_result, _ = login(client, server, P384, password_file)
    registration_request, registration_state = client.start_registration("password")
    login_request, login_state = client.start_login("password")

    objects = (
        client,
        server,
        registration_request,
        registration_state,
        login_request,
        login_state,
        password_file,
        registration,
        registration.upload,
        login_result,
        login_result.finalization,
        login_result.session_keys,
    )
    for obj in objects:
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with pytest.raises(TypeError, match="cannot pickle"):
                operation(obj)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_full_serialized_registration_and_login(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)

    registration, password_file = register(client, server, suite)
    assert len(registration.export_key) == key_len
    assert len(registration.server_s_pk) == point_len

    login_result, server_keys = login(client, server, suite, password_file)
    assert login_result.session_keys.session_key == server_keys.session_key
    assert len(login_result.session_keys.session_key) == key_len
    assert len(server_keys.session_key) == key_len
    assert login_result.session_keys.export_key == registration.export_key
    assert len(login_result.session_keys.export_key) == key_len
    assert server_keys.export_key is None


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_server_setup_roundtrip_and_strict_decoding(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite)

    setup_bytes = server.export_setup()
    assert len(setup_bytes) == setup_len
    restored = OpaqueServer.from_bytes(setup_bytes)
    assert restored.suite == suite
    assert restored.export_setup() == setup_bytes

    login_result, server_keys = login(client, restored, suite, password_file)
    assert login_result.session_keys.session_key == server_keys.session_key

    for invalid in (setup_bytes + b"\x00", setup_bytes[:-1]):
        with pytest.raises(SerializationError):
            OpaqueServer.from_bytes(invalid)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_envelope_layout_and_malformed_inputs(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    request, _ = client.start_registration("password")
    encoded = request.to_bytes()

    assert encoded[:2] == b"OS"
    assert encoded[2] == 1  # Framing version
    assert encoded[3] == 1  # RegistrationRequest kind
    assert int.from_bytes(encoded[4:6], "big") == int(suite)
    assert int.from_bytes(encoded[6:10], "big") == point_len
    assert len(encoded) == 10 + point_len
    assert RegistrationRequest.from_bytes(encoded).to_bytes() == encoded

    bad_magic = bytearray(encoded)
    bad_magic[0] ^= 1
    bad_version = bytearray(encoded)
    bad_version[2] = 2
    bad_kind = bytearray(encoded)
    bad_kind[3] = 0xFF
    bad_suite = bytearray(encoded)
    bad_suite[4:6] = (0xFFFF).to_bytes(2, "big")
    reserved_suite = bytearray(encoded)
    reserved_suite[4:6] = (0).to_bytes(2, "big")
    bad_length = bytearray(encoded)
    bad_length[6:10] = (point_len + 1).to_bytes(4, "big")
    inconsistent_length = bytearray(encoded[:-1])
    inconsistent_length[6:10] = (point_len - 1).to_bytes(4, "big")

    invalid_inputs = [
        b"",
        b"invalid data",
        encoded[:9],
        bytes(bad_magic),
        bytes(bad_version),
        bytes(bad_kind),
        bytes(bad_suite),
        bytes(reserved_suite),
        bytes(bad_length),
        bytes(inconsistent_length),
        encoded[:-1],
        encoded + b"\x00",
    ]
    for invalid in invalid_inputs:
        with pytest.raises(SerializationError):
            RegistrationRequest.from_bytes(invalid)

    with pytest.raises(SerializationError):
        CredentialRequest.from_bytes(encoded)

    # A valid raw opaque-ke payload must not be accepted as a legacy fallback.
    raw_payload = encoded[10:]
    while raw_payload.startswith(b"OS"):
        request, _ = client.start_registration("password")
        raw_payload = request.to_bytes()[10:]
    with pytest.raises(SerializationError):
        RegistrationRequest.from_bytes(raw_payload)


def test_legacy_ristretto_request_is_rejected():
    # Compressed Ristretto255 basepoint: a valid legacy RegistrationRequest.
    legacy = bytes.fromhex(
        "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"
    )
    with pytest.raises(SerializationError):
        RegistrationRequest.from_bytes(legacy)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_every_message_kind_rejects_trailing_data_and_wrong_kinds(
    suite, key_len, point_len, setup_len
):
    artifacts = []
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite, artifacts=artifacts)
    login(client, server, suite, password_file, artifacts=artifacts)

    assert [cls for cls, _ in artifacts] == [
        RegistrationRequest,
        RegistrationResponse,
        RegistrationUpload,
        PasswordFile,
        CredentialRequest,
        CredentialResponse,
        CredentialFinalization,
    ]
    for cls, data in artifacts:
        with pytest.raises(SerializationError):
            cls.from_bytes(data + b"\x00")
        for other_cls, _ in artifacts:
            if other_cls is not cls:
                with pytest.raises(SerializationError):
                    other_cls.from_bytes(data)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_modified_login_header_is_rejected_without_poisoning_original(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite, serialize=False)
    request, client_state = client.start_login("password")

    modified = bytearray(request.to_bytes())
    modified_suite = P521 if suite == P384 else P384
    modified[4:6] = int(modified_suite).to_bytes(2, "big")
    with pytest.raises(SerializationError):
        CredentialRequest.from_bytes(bytes(modified))

    # The untouched request still completes normally.
    response, server_state = server.create_credential_response(
        request, "user", password_file
    )
    result = client.finish_login(response, client_state, "password")
    server_keys = server.finish_login(result.finalization, server_state)
    assert result.session_keys.session_key == server_keys.session_key


def test_cross_suite_registration_checks_preserve_client_state():
    client384 = OpaqueClient(P384)
    client521 = OpaqueClient(P521)
    server384 = OpaqueServer(P384)
    server521 = OpaqueServer(P521)

    request384, state384 = client384.start_registration("password")
    request521, state521 = client521.start_registration("password")
    response521 = server521.create_registration_response(request521, "user")

    with pytest.raises(ProtocolError):
        server384.create_registration_response(request521, "user")
    with pytest.raises(ProtocolError):
        client384.finish_registration(response521, state384, "password")

    # The failed mismatch check did not consume state384.
    response384 = server384.create_registration_response(request384, "user")
    with pytest.raises(ProtocolError):
        client384.finish_registration(response384, state521, "password")
    registration384 = client384.finish_registration(response384, state384, "password")
    with pytest.raises(ProtocolError):
        server521.finish_registration(registration384.upload)

    # The other client can still complete its own flow independently.
    registration521 = client521.finish_registration(response521, state521, "password")
    assert registration521.suite == P521


def test_cross_suite_login_checks_preserve_client_and_server_states():
    client384 = OpaqueClient(P384)
    client521 = OpaqueClient(P521)
    server384 = OpaqueServer(P384)
    server521 = OpaqueServer(P521)
    _, password_file384 = register(client384, server384, P384, serialize=False)
    _, password_file521 = register(client521, server521, P521, serialize=False)

    request384, client_state384 = client384.start_login("password")
    request521, client_state521 = client521.start_login("password")

    with pytest.raises(ProtocolError):
        server384.create_credential_response(request521, "user", password_file384)
    with pytest.raises(ProtocolError):
        server384.create_credential_response(request384, "user", password_file521)

    response521, server_state521 = server521.create_credential_response(
        request521, "user", password_file521
    )
    with pytest.raises(ProtocolError):
        client384.finish_login(response521, client_state384, "password")

    response384, server_state384 = server384.create_credential_response(
        request384, "user", password_file384
    )
    with pytest.raises(ProtocolError):
        client384.finish_login(response384, client_state521, "password")
    login384 = client384.finish_login(response384, client_state384, "password")
    login521 = client521.finish_login(response521, client_state521, "password")

    # Finalization-only and state-only mismatches preserve both server states.
    with pytest.raises(ProtocolError):
        server384.finish_login(login521.finalization, server_state384)
    with pytest.raises(ProtocolError):
        server521.finish_login(login384.finalization, server_state521)
    with pytest.raises(ProtocolError):
        server384.finish_login(login384.finalization, server_state521)
    with pytest.raises(ProtocolError):
        server521.finish_login(login521.finalization, server_state384)

    keys384 = server384.finish_login(login384.finalization, server_state384)
    keys521 = server521.finish_login(login521.finalization, server_state521)
    assert keys384.session_key == login384.session_keys.session_key
    assert keys521.session_key == login521.session_keys.session_key


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_single_use_states_after_success(suite, key_len, point_len, setup_len):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)

    request, registration_state = client.start_registration("password")
    response = server.create_registration_response(request, "user")
    registration = client.finish_registration(response, registration_state, "password")
    with pytest.raises(ProtocolError):
        client.finish_registration(response, registration_state, "password")
    password_file = server.finish_registration(registration.upload)

    request, client_state = client.start_login("password")
    response, server_state = server.create_credential_response(
        request, "user", password_file
    )
    result = client.finish_login(response, client_state, "password")
    with pytest.raises(ProtocolError):
        client.finish_login(response, client_state, "password")

    server.finish_login(result.finalization, server_state)
    with pytest.raises(ProtocolError):
        server.finish_login(result.finalization, server_state)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_wrong_password_fails_for_both_suites(suite, key_len, point_len, setup_len):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite, serialize=False)

    request, client_state = client.start_login("wrong-password")
    response, _ = server.create_credential_response(request, "user", password_file)
    with pytest.raises(AuthenticationError):
        client.finish_login(response, client_state, "wrong-password")
    with pytest.raises(ProtocolError):
        client.finish_login(response, client_state, "wrong-password")


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_tampered_finalization_fails_authentication(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite, serialize=False)

    request, client_state = client.start_login("password")
    response, server_state = server.create_credential_response(
        request, "user", password_file
    )
    result = client.finish_login(response, client_state, "password")

    tampered_bytes = bytearray(result.finalization.to_bytes())
    tampered_bytes[-1] ^= 1
    tampered = CredentialFinalization.from_bytes(bytes(tampered_bytes))
    with pytest.raises(AuthenticationError):
        server.finish_login(tampered, server_state)
    with pytest.raises(ProtocolError):
        server.finish_login(tampered, server_state)


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_tampered_credential_response_fails_and_consumes_client_state(
    suite, key_len, point_len, setup_len
):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)
    _, password_file = register(client, server, suite, serialize=False)

    request, client_state = client.start_login("password")
    response, _ = server.create_credential_response(request, "user", password_file)
    tampered_bytes = bytearray(response.to_bytes())
    tampered_bytes[-1] ^= 1
    tampered = CredentialResponse.from_bytes(bytes(tampered_bytes))

    with pytest.raises(AuthenticationError):
        client.finish_login(tampered, client_state, "password")
    with pytest.raises(ProtocolError):
        client.finish_login(response, client_state, "password")


@pytest.mark.parametrize("suite,key_len,point_len,setup_len", SUITE_CASES)
def test_reregistration_changes_export_key(suite, key_len, point_len, setup_len):
    client = OpaqueClient(suite)
    server = OpaqueServer(suite)

    first, _ = register(
        client, server, suite, password="same-password", user="same-user", serialize=False
    )
    second, password_file = register(
        client, server, suite, password="same-password", user="same-user", serialize=False
    )
    assert first.export_key != second.export_key

    login_result, _ = login(
        client,
        server,
        suite,
        password_file,
        password="same-password",
        user="same-user",
    )
    assert login_result.session_keys.export_key == second.export_key
    assert login_result.session_keys.export_key != first.export_key

"""Signing in with an email and a password, and what is kept of it."""

from __future__ import annotations

import time
from unittest.mock import patch

import pytest

from custom_components.glovo import glovo

from .conftest import credentials, jwt, make_access_token, token_json

IDENTITY = {
    "device_urn": "glv:device:11111111-1111-1111-1111-111111111111",
    "client_id": "cid",
}


def _request(response):
    """Patch the HTTP call; the mock records what was sent."""
    return patch.object(glovo, "_request_json", return_value=response)


def test_login_exchanges_the_password_for_tokens() -> None:
    with _request({"access": credentials()}) as request:
        result = glovo.login("jane@example.com", "pw", IDENTITY)

    method, url = request.call_args.args
    assert (method, url) == ("POST", "https://api.glovoapp.com/oauth/token")
    assert request.call_args.kwargs["body"] == {
        "grantType": "password",
        "username": "jane@example.com",
        "password": "pw",
    }
    # No Authorization header: the website sets it to null for this call.
    assert request.call_args.kwargs.get("access_token") is None
    state = glovo.parse_token_json(result)
    assert state["access_token"].startswith("dh:")
    assert state["refresh_token"] == "dh:opaque.refresh.token"
    assert abs(state["expires_at"] - (time.time() + 1200)) < 5
    assert glovo.identity_of(state) == IDENTITY


def test_login_makes_an_identity_when_it_has_none() -> None:
    with _request({"access": credentials()}) as request:
        result = glovo.login("jane@example.com", "pw")

    urn = glovo.parse_token_json(result)["device_urn"]
    assert urn.startswith("glv:device:")
    assert request.call_args.kwargs["extra_headers"]["Glovo-Device-Urn"] == urn


def test_login_sends_the_headers_of_the_website() -> None:
    with _request({"access": credentials()}) as request:
        glovo.login("jane@example.com", "pw", IDENTITY)

    headers = request.call_args.kwargs["extra_headers"]
    assert headers["Glovo-Device-Urn"] == IDENTITY["device_urn"]
    assert headers["Glovo-Perseus-Client-Id"] == "cid"
    assert headers["Glovo-App-Platform"] == "web"
    assert headers["Glovo-Api-Version"] == glovo.WEB_API_VERSION
    assert "Authorization" not in headers


def test_a_second_factor_is_reported_with_its_token() -> None:
    with (
        _request({"twoFactor": {"twoFactorToken": "2fa-token"}}),
        pytest.raises(glovo.GlovoTwoFactorRequired) as raised,
    ):
        glovo.login("jane@example.com", "pw", IDENTITY)

    assert raised.value.two_factor_token == "2fa-token"
    assert raised.value.identity == IDENTITY


@pytest.mark.parametrize("response", [{}, {"access": {}}, {"twoFactor": {}}, None, "x"])
def test_an_unexpected_answer_is_an_error(response) -> None:
    with _request(response), pytest.raises(RuntimeError):
        glovo.login("jane@example.com", "pw", IDENTITY)


def test_a_refused_password_is_an_api_error() -> None:
    refused = glovo.GlovoApiError(401, {})
    with (
        patch.object(glovo, "_request_json", side_effect=refused),
        pytest.raises(glovo.GlovoApiError) as raised,
    ):
        glovo.login("jane@example.com", "wrong", IDENTITY)

    assert raised.value.status == 401


def test_the_code_finishes_the_sign_in() -> None:
    with _request(credentials()) as request:
        result = glovo.verify_two_factor("2fa-token", "123456", IDENTITY)

    assert request.call_args.args == (
        "POST",
        "https://api.glovoapp.com/oauth/2fa/phone_verification/validate",
    )
    assert request.call_args.kwargs["body"] == {
        "twoFactorToken": "2fa-token",
        "code": "123456",
    }
    state = glovo.parse_token_json(result)
    assert state["refresh_token"] == "dh:opaque.refresh.token"
    assert glovo.identity_of(state) == IDENTITY


def test_the_code_can_be_asked_for() -> None:
    with _request({}) as request:
        glovo.start_two_factor("2fa-token", IDENTITY)

    assert request.call_args.args[1].endswith("/oauth/2fa/phone_verification/start")
    assert request.call_args.kwargs["body"] == {"twoFactorToken": "2fa-token"}


def test_the_login_methods_are_asked_with_the_email_quoted() -> None:
    answer = {"data": {"authenticationMethods": ["GOOGLE", "PASSWORD"]}}
    with _request(answer) as request:
        methods = glovo.get_login_methods("jane+x@example.com", IDENTITY)

    assert methods == ["GOOGLE", "PASSWORD"]
    assert request.call_args.args[1].endswith(
        "/v3/customers/auth/jane%2Bx%40example.com/methods"
    )


def test_unknown_login_methods_are_none() -> None:
    with patch.object(glovo, "_request_json", side_effect=glovo.GlovoApiError(404, {})):
        assert glovo.get_login_methods("jane@example.com") is None
    with _request({"data": {}}):
        assert glovo.get_login_methods("jane@example.com") is None


def test_a_token_without_an_identity_sends_no_extra_headers() -> None:
    assert glovo.client_headers({"access_token": "x"}) == {}
    assert glovo.identity_of({"device_urn": "", "client_id": 5}) == {}


def test_every_request_has_an_id_of_its_own() -> None:
    first = glovo.client_headers(IDENTITY)["Glovo-Request-Id"]
    second = glovo.client_headers(IDENTITY)["Glovo-Request-Id"]

    assert first != second


def test_the_account_id_is_in_the_access_token_when_the_refresh_token_is_opaque() -> (
    None
):
    state = glovo.dump_token_json(
        {"access_token": make_access_token(sub="777"), "refresh_token": "dh:opaque.x.y"}
    )

    assert glovo.get_account_id(state) == "777"


def test_the_account_id_of_an_older_token_is_still_its_user_id() -> None:
    refresh = jwt({"payload": '{"userId": 55, "deviceId": 1}'})
    state = glovo.dump_token_json(
        {"access_token": make_access_token(sub="777"), "refresh_token": refresh}
    )

    assert glovo.get_account_id(state) == "55"


def test_there_is_no_account_id_without_tokens() -> None:
    assert glovo.get_account_id("") is None
    assert glovo.get_account_id('{"refresh_token": "x"}') is None


def test_the_prefix_is_not_part_of_the_claims() -> None:
    token = make_access_token(sub="9")

    assert glovo._decode_jwt_payload(token)["sub"] == "9"
    assert glovo._decode_jwt_payload(token.removeprefix("dh:"))["sub"] == "9"


def test_a_refresh_keeps_the_identity_and_sends_its_headers() -> None:
    old = glovo.dump_token_json(
        {
            "access_token": make_access_token(ttl=10),
            "refresh_token": "dh:old",
            "expires_at": int(time.time()) + 10,
            **IDENTITY,
        }
    )
    with _request(credentials(refresh="dh:new")) as request:
        access, new = glovo.ensure_access_token(old)

    state = glovo.parse_token_json(new)
    assert state["refresh_token"] == "dh:new"
    assert glovo.identity_of(state) == IDENTITY
    assert access == state["access_token"]
    assert request.call_args.args == ("POST", "https://api.glovoapp.com/oauth/refresh")
    assert request.call_args.kwargs["body"] == {"refreshToken": "dh:old"}
    assert (
        request.call_args.kwargs["extra_headers"]["Glovo-Device-Urn"]
        == IDENTITY["device_urn"]
    )


def test_a_pasted_token_is_refreshed_as_before() -> None:
    old = glovo.dump_token_json(
        {"access_token": "x", "refresh_token": "eyJold", "expires_at": 1}
    )
    with _request(credentials(refresh="eyJnew")) as request:
        _, new = glovo.ensure_access_token(old)

    assert request.call_args.kwargs["extra_headers"] == {}
    assert glovo.identity_of(glovo.parse_token_json(new)) == {}


def test_the_access_token_is_sent_as_is_with_the_headers() -> None:
    state = token_json(**IDENTITY)
    with _request({"email": "jane@example.com"}) as request:
        glovo.get_profile_email(state)

    kwargs = request.call_args.kwargs
    assert kwargs["access_token"].startswith("dh:")
    assert kwargs["extra_headers"]["Glovo-Device-Urn"] == IDENTITY["device_urn"]


def test_a_new_identity_is_the_device_glovo_registers() -> None:
    with _request({"urn": "glv:device:from-glovo", "other": 1}) as request:
        identity = glovo.new_identity()

    assert identity["device_urn"] == "glv:device:from-glovo"
    assert identity["client_id"]
    assert request.call_args.args == (
        "POST",
        "https://api.glovoapp.com/identity/v4/devices",
    )
    sent = request.call_args.kwargs["body"]["fingerprints"]
    assert sent[0]["provider"] == "ThumbmarkJS"
    assert len(sent[0]["fingerprint"]) == 32
    # The device does not exist yet, so no device id is sent with the request.
    assert "Glovo-Device-Urn" not in request.call_args.kwargs["extra_headers"]
    assert (
        request.call_args.kwargs["extra_headers"]["Glovo-Perseus-Client-Id"]
        == (identity["client_id"])
    )


@pytest.mark.parametrize(
    "failure",
    [glovo.GlovoApiError(400, {"code": "x"}), OSError("down")],
)
def test_an_identity_of_our_own_is_used_when_glovo_does_not_register_one(
    failure,
) -> None:
    with patch.object(glovo, "_request_json", side_effect=failure):
        identity = glovo.new_identity()

    assert identity["device_urn"].startswith("glv:device:")


def test_an_answer_without_a_device_id_falls_back_too() -> None:
    with _request({"nothing": "here"}):
        identity = glovo.new_identity()

    assert identity["device_urn"].startswith("glv:device:")


def test_an_error_is_described_in_a_short_line() -> None:
    assert glovo.describe_error(glovo.GlovoApiError(403, {"error": "nope"})) == (
        'HTTP 403 {"error": "nope"}'
    )
    long = glovo.describe_error(glovo.GlovoApiError(403, "<html>" + "x" * 5000))
    assert len(long) < 200
    assert glovo.describe_error(glovo.GlovoApiError(500, "")) == "HTTP 500"

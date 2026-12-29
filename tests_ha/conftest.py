"""Fixtures shared by the tests."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Generator
from typing import Any
from unittest.mock import patch

import pytest

from custom_components.glovo import glovo


@pytest.fixture(autouse=True)
def _enable_custom_integrations(enable_custom_integrations: None) -> None:
    """Let Home Assistant load custom_components/glovo."""


def jwt(claims: dict[str, Any]) -> str:
    """A JWT-shaped string with the claims; the signature is not a real one."""

    def part(data: dict[str, Any]) -> str:
        raw = json.dumps(data).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{part({'alg': 'RS256', 'typ': 'JWT'})}.{part(claims)}.c2ln"


def make_access_token(sub: str = "4242", ttl: int = 1200, prefix: str = "dh:") -> str:
    now = int(time.time())
    return prefix + jwt({"sub": sub, "iat": now, "exp": now + ttl})


def credentials(
    sub: str = "4242", refresh: str = "dh:opaque.refresh.token"
) -> dict[str, Any]:
    """What /oauth/token has under "access", and what /oauth/refresh answers."""
    return {
        "accessToken": make_access_token(sub),
        "tokenType": "bearer",
        "expiresIn": 1199,
        "refreshToken": refresh,
    }


def token_json(sub: str = "4242", **identity: str) -> str:
    """A stored token state as the integration keeps it."""
    creds = credentials(sub)
    return glovo.dump_token_json(
        {
            "access_token": creds["accessToken"],
            "refresh_token": creds["refreshToken"],
            "expires_at": int(time.time()) + 1200,
            **identity,
        }
    )


@pytest.fixture
def no_network() -> Generator[None]:
    """Fail any test that would reach Glovo."""
    with patch.object(
        glovo, "_request_json", side_effect=AssertionError("unexpected request")
    ):
        yield

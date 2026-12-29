"""Signing in again with the stored password when Glovo rejects the tokens."""

from __future__ import annotations

from unittest.mock import patch

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.glovo import glovo
from custom_components.glovo.const import CONF_SCAN_INTERVAL, CONF_TOKEN, DOMAIN

from .conftest import token_json

IDENTITY = {
    "device_urn": "glv:device:33333333-3333-3333-3333-333333333333",
    "client_id": "cid",
}


def _entry(**data: str) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        unique_id="4242",
        title="Glovo",
        data={CONF_TOKEN: token_json(**IDENTITY), **data},
        options={CONF_SCAN_INTERVAL: 15},
    )


def _rejected_once():
    """Glovo turns the stored tokens down on the first call and takes any token after."""
    calls = {"n": 0}

    def fetch(token, **_):
        calls["n"] += 1
        if calls["n"] == 1:
            raise glovo.GlovoApiError(401, {})
        return glovo.empty_active_order_summary(), token

    return fetch, calls


async def _setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


async def test_rejected_tokens_are_replaced_by_signing_in_again(
    hass: HomeAssistant,
) -> None:
    entry = _entry(**{CONF_EMAIL: "jane@example.com", CONF_PASSWORD: "pw"})
    fetch, calls = _rejected_once()
    fresh = token_json(sub="4242", **IDENTITY)
    with (
        patch.object(glovo, "get_last_active_order_summary", side_effect=fetch),
        patch.object(glovo, "login", return_value=fresh) as login,
    ):
        await _setup(hass, entry)

    assert entry.state is ConfigEntryState.LOADED
    assert calls["n"] == 2
    # As the same device as before.
    assert login.call_args.args == ("jane@example.com", "pw", IDENTITY)
    assert entry.data[CONF_TOKEN] == fresh


async def test_without_a_password_a_rejection_starts_reauthentication(
    hass: HomeAssistant,
) -> None:
    entry = _entry()
    with (
        patch.object(
            glovo,
            "get_last_active_order_summary",
            side_effect=glovo.GlovoApiError(401, {}),
        ),
        patch.object(glovo, "login") as login,
    ):
        await _setup(hass, entry)

    login.assert_not_called()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert any(
        flow["context"]["source"] == "reauth"
        for flow in hass.config_entries.flow.async_progress()
    )


async def test_a_refused_password_starts_reauthentication(hass: HomeAssistant) -> None:
    entry = _entry(**{CONF_EMAIL: "jane@example.com", CONF_PASSWORD: "changed"})
    with (
        patch.object(
            glovo,
            "get_last_active_order_summary",
            side_effect=glovo.GlovoApiError(401, {}),
        ),
        patch.object(glovo, "login", side_effect=glovo.GlovoApiError(401, {})),
    ):
        await _setup(hass, entry)

    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert any(
        flow["context"]["source"] == "reauth"
        for flow in hass.config_entries.flow.async_progress()
    )


async def test_a_code_wanted_at_sign_in_starts_reauthentication(
    hass: HomeAssistant,
) -> None:
    entry = _entry(**{CONF_EMAIL: "jane@example.com", CONF_PASSWORD: "pw"})
    with (
        patch.object(
            glovo,
            "get_last_active_order_summary",
            side_effect=glovo.GlovoApiError(401, {}),
        ),
        patch.object(
            glovo, "login", side_effect=glovo.GlovoTwoFactorRequired("2fa", IDENTITY)
        ),
    ):
        await _setup(hass, entry)

    assert entry.state is ConfigEntryState.SETUP_ERROR


async def test_glovo_being_down_is_not_a_reason_to_sign_in_again(
    hass: HomeAssistant,
) -> None:
    entry = _entry(**{CONF_EMAIL: "jane@example.com", CONF_PASSWORD: "pw"})
    with (
        patch.object(
            glovo,
            "get_last_active_order_summary",
            side_effect=glovo.GlovoApiError(503, {}),
        ),
        patch.object(glovo, "login") as login,
    ):
        await _setup(hass, entry)

    login.assert_not_called()
    assert entry.state is ConfigEntryState.SETUP_RETRY


async def test_signing_in_is_not_tried_again_within_minutes(
    hass: HomeAssistant,
) -> None:
    entry = _entry(**{CONF_EMAIL: "jane@example.com", CONF_PASSWORD: "pw"})
    empty = glovo.empty_active_order_summary()
    answers = [
        (empty, token_json(**IDENTITY)),  # set up
        glovo.GlovoApiError(401, {}),  # the tokens are rejected: sign in
        (empty, token_json(**IDENTITY)),  # works again
        glovo.GlovoApiError(401, {}),  # rejected again at once: do not sign in again
    ]
    with (
        patch.object(glovo, "get_last_active_order_summary", side_effect=answers),
        patch.object(glovo, "login", return_value=token_json(**IDENTITY)) as login,
    ):
        await _setup(hass, entry)
        await entry.runtime_data.async_refresh()
        assert login.call_count == 1
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()

    assert login.call_count == 1
    assert any(
        flow["context"]["source"] == "reauth"
        for flow in hass.config_entries.flow.async_progress()
    )

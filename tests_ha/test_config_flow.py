"""Adding an account with an email and a password, and signing in again."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant import config_entries
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.glovo import glovo
from custom_components.glovo.const import CONF_SCAN_INTERVAL, CONF_TOKEN, DOMAIN

from .conftest import token_json

IDENTITY = {
    "device_urn": "glv:device:22222222-2222-2222-2222-222222222222",
    "client_id": "cid",
}
EMAIL = "jane.doe@example.com"


@pytest.fixture(autouse=True)
def glovo_api() -> Generator[dict[str, Any]]:
    """Stand in for Glovo: signing in works, and no order is active."""
    mocks: dict[str, Any] = {}
    with (
        patch.object(
            glovo, "get_login_methods", return_value=["GOOGLE", "PASSWORD"]
        ) as methods,
        patch.object(glovo, "new_identity", return_value=dict(IDENTITY)),
        patch.object(glovo, "login", return_value=token_json(**IDENTITY)) as login,
        patch.object(glovo, "start_two_factor") as start,
        patch.object(
            glovo, "verify_two_factor", return_value=token_json(**IDENTITY)
        ) as verify,
        patch.object(glovo, "get_profile_email", side_effect=lambda t: (EMAIL, t)),
        patch.object(
            glovo,
            "get_last_active_order_summary",
            side_effect=lambda t, **_: (glovo.empty_active_order_summary(), t),
        ),
    ):
        mocks.update(methods=methods, login=login, start=start, verify=verify)
        yield mocks


async def _start_password_form(hass: HomeAssistant) -> dict[str, Any]:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["password", "token"]
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "password"}
    )


def _typed(**more: Any) -> dict[str, Any]:
    return {CONF_EMAIL: EMAIL, CONF_PASSWORD: "pw", CONF_SCAN_INTERVAL: 15, **more}


async def test_an_account_is_added_with_its_email_and_password(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    form = await _start_password_form(hass)
    assert form["step_id"] == "password"

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "jane.doe"
    assert result["data"][CONF_EMAIL] == EMAIL
    assert result["data"][CONF_PASSWORD] == "pw"
    assert (
        glovo.identity_of(glovo.parse_token_json(result["data"][CONF_TOKEN]))
        == IDENTITY
    )
    assert result["result"].unique_id == "4242"
    assert glovo_api["login"].call_args.args[:2] == (EMAIL, "pw")


async def test_the_name_comes_from_the_typed_email_without_asking_glovo(
    hass: HomeAssistant,
) -> None:
    form = await _start_password_form(hass)

    with patch.object(glovo, "get_profile_email") as profile:
        result = await hass.config_entries.flow.async_configure(
            form["flow_id"], _typed(**{CONF_EMAIL: "User@Example.com"})
        )

    assert result["title"] == "User"
    profile.assert_not_called()


async def test_the_name_of_a_pasted_token_comes_from_the_profile_email(
    hass: HomeAssistant,
) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    form = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "token"}
    )
    with patch.object(glovo, "build_token_json", return_value=token_json()):
        result = await hass.config_entries.flow.async_configure(
            form["flow_id"], {"refresh_token": "eyJpasted", CONF_SCAN_INTERVAL: 15}
        )

    assert result["title"] == "jane.doe"


async def test_the_name_is_the_account_id_when_there_is_no_email(
    hass: HomeAssistant,
) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    form = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "token"}
    )
    with (
        patch.object(glovo, "build_token_json", return_value=token_json()),
        patch.object(glovo, "get_profile_email", side_effect=lambda t: (None, t)),
    ):
        result = await hass.config_entries.flow.async_configure(
            form["flow_id"], {"refresh_token": "eyJpasted", CONF_SCAN_INTERVAL: 15}
        )

    assert result["title"] == "Glovo 4242"


async def test_a_named_account_uses_the_name(hass: HomeAssistant) -> None:
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(
        form["flow_id"], _typed(name="Mine")
    )

    assert result["title"] == "Mine"


async def test_a_wrong_password_is_reported_and_can_be_retyped(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["login"].side_effect = glovo.GlovoApiError(401, {})
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "sign_in_refused"}
    # What Glovo answered is shown, so that a refusal can be told from a typo.
    assert result["description_placeholders"]["detail"] == "HTTP 401 {}"

    glovo_api["login"].side_effect = None
    glovo_api["login"].return_value = token_json(**IDENTITY)
    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_an_account_that_signs_in_with_google_is_told_so(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["methods"].return_value = ["GOOGLE"]
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["errors"] == {"base": "no_password_login"}
    glovo_api["login"].assert_not_called()


async def test_glovo_being_unreachable_is_reported(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["login"].side_effect = glovo.GlovoApiError(503, {})
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["errors"] == {"base": "cannot_connect"}


async def test_the_same_account_cannot_be_added_twice(hass: HomeAssistant) -> None:
    MockConfigEntry(
        domain=DOMAIN, unique_id="4242", title="Other", data={}
    ).add_to_hass(hass)
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_a_code_is_asked_for_when_glovo_wants_one(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["login"].side_effect = glovo.GlovoTwoFactorRequired("2fa", IDENTITY)
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "two_factor"
    glovo_api["start"].assert_called_once()

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"code": " 123456 "}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert glovo_api["verify"].call_args.args == ("2fa", "123456", IDENTITY)
    assert result["data"][CONF_EMAIL] == EMAIL
    assert result["data"][CONF_PASSWORD] == "pw"


async def test_a_wrong_code_can_be_retyped(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["login"].side_effect = glovo.GlovoTwoFactorRequired("2fa", IDENTITY)
    glovo_api["verify"].side_effect = glovo.GlovoApiError(400, {})
    form = await _start_password_form(hass)
    step = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    result = await hass.config_entries.flow.async_configure(
        step["flow_id"], {"code": "000000"}
    )

    assert result["step_id"] == "two_factor"
    assert result["errors"] == {"base": "invalid_code"}
    # The code is not asked for again just because the form is shown again.
    glovo_api["start"].assert_called_once()

    glovo_api["verify"].side_effect = None
    glovo_api["verify"].return_value = token_json(**IDENTITY)
    result = await hass.config_entries.flow.async_configure(
        step["flow_id"], {"code": "123456"}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_a_code_that_cannot_be_started_is_still_asked_for(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    glovo_api["login"].side_effect = glovo.GlovoTwoFactorRequired("2fa", IDENTITY)
    glovo_api["start"].side_effect = glovo.GlovoApiError(400, {})
    form = await _start_password_form(hass)

    result = await hass.config_entries.flow.async_configure(form["flow_id"], _typed())

    assert result["step_id"] == "two_factor"


async def test_a_pasted_token_still_works(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    form = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "token"}
    )
    with patch.object(glovo, "build_token_json", return_value=token_json()):
        result = await hass.config_entries.flow.async_configure(
            form["flow_id"],
            {"refresh_token": "eyJpasted", CONF_SCAN_INTERVAL: 15},
        )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert CONF_EMAIL not in result["data"]


async def test_a_token_starting_with_dh_is_turned_down(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    form = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "token"}
    )

    result = await hass.config_entries.flow.async_configure(
        form["flow_id"], {"refresh_token": "dh:abc", CONF_SCAN_INTERVAL: 15}
    )

    assert result["errors"] == {"base": "unsupported_token_format"}


async def test_reauthentication_asks_only_for_the_password(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="4242",
        title="Glovo",
        data={
            CONF_TOKEN: token_json(**IDENTITY),
            CONF_EMAIL: EMAIL,
            CONF_PASSWORD: "old",
        },
        options={CONF_SCAN_INTERVAL: 15},
    )
    entry.add_to_hass(hass)

    result = await entry.start_reauth_flow(hass)

    assert result["step_id"] == "reauth_password"
    assert result["description_placeholders"]["email"] == EMAIL

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_PASSWORD: "new"}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_PASSWORD] == "new"
    assert entry.data[CONF_EMAIL] == EMAIL
    assert glovo_api["login"].call_args.args[:2] == (EMAIL, "new")


async def test_reauthentication_refuses_another_account(
    hass: HomeAssistant, glovo_api: dict[str, Any]
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="999",
        title="Glovo",
        data={
            CONF_TOKEN: token_json(sub="999"),
            CONF_EMAIL: EMAIL,
            CONF_PASSWORD: "old",
        },
        options={CONF_SCAN_INTERVAL: 15},
    )
    entry.add_to_hass(hass)
    result = await entry.start_reauth_flow(hass)

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_PASSWORD: "new"}
    )

    assert result["errors"] == {"base": "wrong_account"}


async def test_an_entry_with_only_a_token_is_reauthenticated_with_a_token(
    hass: HomeAssistant,
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="4242",
        title="Glovo",
        data={CONF_TOKEN: token_json()},
        options={CONF_SCAN_INTERVAL: 15},
    )
    entry.add_to_hass(hass)

    result = await entry.start_reauth_flow(hass)

    assert result["step_id"] == "reauth_confirm"

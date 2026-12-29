"""Config and options flow for the Glovo integration."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
    SOURCE_REAUTH,
)
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector

from . import glovo
from .const import (
    CONF_REFRESH_TOKEN,
    CONF_NAME,
    CONF_SCAN_INTERVAL,
    CONF_TOKEN,
    DEFAULT_NAME,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
)
from .coordinator import GlovoConfigEntry

_LOGGER = logging.getLogger(__name__)

_REFRESH_TOKEN_SELECTOR = selector.TextSelector(
    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
)
_EMAIL_SELECTOR = selector.TextSelector(
    selector.TextSelectorConfig(
        type=selector.TextSelectorType.EMAIL, autocomplete="username"
    )
)
_PASSWORD_SELECTOR = selector.TextSelector(
    selector.TextSelectorConfig(
        type=selector.TextSelectorType.PASSWORD, autocomplete="current-password"
    )
)
_CODE_SELECTOR = selector.TextSelector(
    selector.TextSelectorConfig(autocomplete="one-time-code")
)


def _scan_interval_selector() -> selector.NumberSelector:
    return selector.NumberSelector(
        selector.NumberSelectorConfig(
            min=MIN_SCAN_INTERVAL,
            max=MAX_SCAN_INTERVAL,
            step=1,
            mode=selector.NumberSelectorMode.BOX,
            unit_of_measurement="s",
        )
    )


async def _validate_refresh_token(hass, refresh_token: str) -> tuple[str | None, str | None]:
    """Validate a refresh token. Returns (token_json, error_code)."""
    if refresh_token.strip().startswith("dh:"):
        # /oauth/refresh answers 401 for these, so say why instead of
        # reporting an invalid token.
        return None, "unsupported_token_format"
    try:
        token_json = await hass.async_add_executor_job(
            glovo.build_token_json, refresh_token
        )
    except glovo.GlovoApiError as err:
        if err.status in (400, 401, 403):
            return None, "invalid_auth"
        return None, "cannot_connect"
    except Exception:  # noqa: BLE001 - surface any failure as a flow error
        _LOGGER.exception("Unexpected error validating Glovo refresh token")
        return None, "cannot_connect"
    return token_json, None


def _sign_in(
    email: str, password: str
) -> tuple[str | None, glovo.GlovoTwoFactorRequired | None, str | None, str]:
    """Sign in with an email and a password (blocking).

    Returns (token_json, two_factor, error_code, detail): one of the first three is set, and
    the detail says what Glovo answered when it refused.
    """
    identity = glovo.new_identity()
    methods = glovo.get_login_methods(email, identity)
    if methods and "PASSWORD" not in methods:
        return None, None, "no_password_login", ""
    try:
        return glovo.login(email, password, identity), None, None, ""
    except glovo.GlovoTwoFactorRequired as err:
        return None, err, None, ""
    except glovo.GlovoApiError as err:
        detail = glovo.describe_error(err)
        _LOGGER.warning("Glovo refused the sign-in: %s", detail)
        if err.status in (400, 401, 403):
            return None, None, "sign_in_refused", detail
        return None, None, "cannot_connect", detail
    except Exception:  # noqa: BLE001 - surface any failure as a flow error
        _LOGGER.exception("Unexpected error signing in to Glovo")
        return None, None, "cannot_connect", ""


def _verify_code(
    pending: glovo.GlovoTwoFactorRequired, code: str
) -> tuple[str | None, str | None]:
    """Finish a sign-in with the code (blocking). Returns (token_json, error_code)."""
    try:
        return (
            glovo.verify_two_factor(pending.two_factor_token, code, pending.identity),
            None,
        )
    except glovo.GlovoApiError as err:
        if err.status in (400, 401, 403, 404, 422):
            return None, "invalid_code"
        return None, "cannot_connect"
    except Exception:  # noqa: BLE001 - surface any failure as a flow error
        _LOGGER.exception("Unexpected error verifying the Glovo code")
        return None, "cannot_connect"


def _start_code(pending: glovo.GlovoTwoFactorRequired) -> None:
    """Ask Glovo to send the code (blocking); the sign-in may have sent it already."""
    try:
        glovo.start_two_factor(pending.two_factor_token, pending.identity)
    except Exception:  # noqa: BLE001 - the code form is shown either way
        _LOGGER.debug("Glovo did not start the verification", exc_info=True)


def _is_legacy_unique_id(unique_id: str | None) -> bool:
    """Entries created before multi-account support have no real account id."""
    return unique_id in (None, DOMAIN)


async def _default_account_name(
    hass: HomeAssistant, token_json: str, account_id: str, email: str | None = None
) -> tuple[str, str]:
    """Build a default entry name tied to the account. Returns (name, token_json).

    The name is the part of the account email before the "@" (jane.doe@example.com becomes
    jane.doe). The email is the one that was typed when there is one, otherwise it is read
    from the profile; failing that the name is "Glovo" and the account id. Never fails: the
    profile lookup is display-only. The returned token JSON must be stored, as the lookup may
    have rotated the refresh token.
    """
    if not email:
        try:
            email, token_json = await hass.async_add_executor_job(
                glovo.get_profile_email, token_json
            )
        except Exception:  # noqa: BLE001 - cosmetic lookup must never block setup
            _LOGGER.debug("Could not fetch Glovo profile for the default name")
            email = None
    username = glovo.email_username(email) if email else ""
    if username:
        return username, token_json
    return f"{DEFAULT_NAME} {account_id}", token_json


def _account_in_use(
    hass: HomeAssistant, account_id: str, exclude: ConfigEntry | None = None
) -> bool:
    """Return True when another entry already uses this account id."""
    return any(
        e.unique_id == account_id and (exclude is None or e.entry_id != exclude.entry_id)
        for e in hass.config_entries.async_entries(DOMAIN)
    )


def _check_entry_account(
    hass: HomeAssistant, entry: ConfigEntry, token_json: str
) -> tuple[str | None, str | None]:
    """Check a new token belongs to the account an existing entry tracks.

    Returns (unique_id_to_store, error_code). For legacy entries (no real
    account id yet) the id read from the token is returned so the caller can
    persist it, unless another entry already tracks that account.
    """
    account_id = glovo.get_account_id(token_json)
    if _is_legacy_unique_id(entry.unique_id):
        if account_id is None:
            return None, None  # nothing to compare against; keep legacy state
        if _account_in_use(hass, account_id, exclude=entry):
            return None, "account_in_use"
        return account_id, None
    if account_id is None:
        return None, "cannot_identify_account"
    if account_id != entry.unique_id:
        return None, "wrong_account"
    return None, None


class _ValidatedTokenMixin:
    """Reuse a validated token when the same form is submitted again.

    Validating exchanges the pasted refresh token, which can invalidate it. If
    a later check fails and the form is shown again, the already validated
    token JSON is used instead of exchanging the pasted token a second time.
    """

    hass: HomeAssistant
    _validated: tuple[str, str] | None = None  # (pasted token, token_json)

    async def _async_validate_token(
        self, pasted: str
    ) -> tuple[str | None, str | None]:
        """Validate a pasted token, or return the result of an earlier call."""
        pasted = pasted.strip()
        if self._validated is not None and self._validated[0] == pasted:
            return self._validated[1], None
        token_json, error = await _validate_refresh_token(self.hass, pasted)
        if token_json is not None and error is None:
            self._validated = (pasted, token_json)
        return token_json, error

    def _remember_token_json(self, pasted: str, token_json: str) -> None:
        """Replace the stored result after the token was rotated again."""
        self._validated = (pasted.strip(), token_json)


class GlovoConfigFlow(_ValidatedTokenMixin, ConfigFlow, domain=DOMAIN):
    """Handle the Glovo config flow."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: GlovoConfigEntry) -> GlovoOptionsFlow:
        """Return the options flow handler."""
        return GlovoOptionsFlow()

    # Set while a sign-in waits for the code Glovo sent to the account's phone.
    _pending_code: glovo.GlovoTwoFactorRequired | None = None
    _code_started = False
    # What the user typed on the sign-in form, kept while the code is asked for.
    _sign_in_input: dict[str, Any] | None = None
    # The result of a sign-in, so that showing the form again does not sign in again.
    _signed_in: tuple[tuple[str, str], str] | None = None
    # An error to show on the sign-in form when it comes back after the code step.
    _carry_error: str | None = None
    # What Glovo answered when it refused the sign-in, to show with the error.
    _detail = ""

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose how to sign in."""
        return self.async_show_menu(
            step_id="user", menu_options=["password", "token"]
        )

    async def async_step_password(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Add an account with its email and password."""
        errors: dict[str, str] = {}
        if user_input is None and self._carry_error:
            errors["base" if self._carry_error != "name_exists" else CONF_NAME] = (
                self._carry_error
            )
            self._carry_error = None
        if user_input is not None:
            self._sign_in_input = user_input
            result, error = await self._async_sign_in_with(user_input)
            if result is not None:
                return result
            errors["base" if error != "name_exists" else CONF_NAME] = error or ""

        user_input = user_input or self._sign_in_input or {}
        return self.async_show_form(
            step_id="password",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_NAME, default=user_input.get(CONF_NAME, "")): str,
                    vol.Required(
                        CONF_EMAIL, default=user_input.get(CONF_EMAIL, "")
                    ): _EMAIL_SELECTOR,
                    vol.Required(CONF_PASSWORD): _PASSWORD_SELECTOR,
                    vol.Required(
                        CONF_SCAN_INTERVAL,
                        default=user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
                    ): _scan_interval_selector(),
                }
            ),
            description_placeholders={"detail": self._detail},
            errors=errors,
        )

    async def _async_sign_in_with(
        self, user_input: dict[str, Any]
    ) -> tuple[ConfigFlowResult | None, str | None]:
        """Sign in with the typed email and password and go on, or say what failed."""
        email = user_input[CONF_EMAIL].strip()
        password = user_input[CONF_PASSWORD]
        if self._signed_in is not None and self._signed_in[0] == (email, password):
            return await self._async_signed_in(self._signed_in[1])
        token_json, pending, error, self._detail = await self.hass.async_add_executor_job(
            _sign_in, email, password
        )
        if pending is not None:
            self._pending_code = pending
            self._code_started = False
            return await self.async_step_two_factor(), None
        if error or token_json is None:
            return None, error or "cannot_connect"
        self._signed_in = ((email, password), token_json)
        return await self._async_signed_in(token_json)

    async def async_step_two_factor(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the code Glovo sent to the phone of the account."""
        pending = self._pending_code
        if pending is None:
            return await self.async_step_user()
        errors: dict[str, str] = {}
        if user_input is None and not self._code_started:
            self._code_started = True
            await self.hass.async_add_executor_job(_start_code, pending)
        if user_input is not None:
            token_json, error = await self.hass.async_add_executor_job(
                _verify_code, pending, user_input["code"].strip()
            )
            if error or token_json is None:
                errors["base"] = error or "cannot_connect"
            else:
                typed = self._sign_in_input or {}
                self._signed_in = (
                    (typed.get(CONF_EMAIL, "").strip(), typed.get(CONF_PASSWORD, "")),
                    token_json,
                )
                self._pending_code = None
                result, error = await self._async_signed_in(token_json)
                if result is not None:
                    return result
                self._carry_error = error or "cannot_connect"
                return await self.async_step_password(None)
        return self.async_show_form(
            step_id="two_factor",
            data_schema=vol.Schema({vol.Required("code"): _CODE_SELECTOR}),
            description_placeholders={"detail": ""},
            errors=errors,
        )

    async def _async_signed_in(
        self, token_json: str
    ) -> tuple[ConfigFlowResult | None, str | None]:
        """A sign-in worked: create the entry, or update the one being re-authenticated."""
        typed = self._sign_in_input or {}
        credentials = {
            CONF_EMAIL: typed.get(CONF_EMAIL, "").strip(),
            CONF_PASSWORD: typed.get(CONF_PASSWORD, ""),
        }
        if self.source == SOURCE_REAUTH:
            entry = self._get_reauth_entry()
            unique_id, error = _check_entry_account(self.hass, entry, token_json)
            if error:
                return None, error
            kwargs: dict[str, Any] = {"unique_id": unique_id} if unique_id else {}
            return (
                self.async_update_reload_and_abort(
                    entry,
                    data={**entry.data, CONF_TOKEN: token_json, **credentials},
                    **kwargs,
                ),
                None,
            )
        return await self._async_create_account(
            token_json,
            typed,
            extra=credentials,
        )

    async def _async_create_account(
        self,
        token_json: str,
        user_input: dict[str, Any],
        extra: dict[str, Any],
        remember: Callable[[str], None] | None = None,
    ) -> tuple[ConfigFlowResult | None, str | None]:
        """Create the entry for a signed-in account, one per Glovo account."""
        account_id = glovo.get_account_id(token_json)
        if account_id is None:
            return None, "cannot_identify_account"
        # Dedupe on the account first, so re-adding an account never reports a
        # misleading name clash.
        await self.async_set_unique_id(account_id)
        self._abort_if_unique_id_configured()
        # Blank name -> the email before the "@", e.g. "jane.doe", or "Glovo 69769802".
        name = (user_input.get(CONF_NAME) or "").strip()
        if not name:
            name, token_json = await _default_account_name(
                self.hass, token_json, account_id, extra.get(CONF_EMAIL)
            )
            # The profile lookup may have rotated the token again.
            if remember is not None:
                remember(token_json)
        if name.casefold() in {
            e.title.casefold() for e in self.hass.config_entries.async_entries(DOMAIN)
        }:
            return None, "name_exists"
        return (
            self.async_create_entry(
                title=name,
                data={CONF_TOKEN: token_json, **extra},
                options={
                    CONF_SCAN_INTERVAL: int(
                        user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
                    ),
                },
            ),
            None,
        )

    async def async_step_token(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Add an account with a refresh token copied from glovoapp.com."""
        errors: dict[str, str] = {}
        if user_input is not None:
            token_json, error = await self._async_validate_token(
                user_input[CONF_REFRESH_TOKEN]
            )
            if error or token_json is None:
                errors["base"] = error or "cannot_connect"
            else:
                result, error = await self._async_create_account(
                    token_json,
                    user_input,
                    extra={},
                    remember=lambda new: self._remember_token_json(
                        user_input[CONF_REFRESH_TOKEN], new
                    ),
                )
                if result is not None:
                    return result
                errors["base" if error != "name_exists" else CONF_NAME] = error or ""

        return self.async_show_form(
            step_id="token",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_NAME): str,
                    vol.Required(CONF_REFRESH_TOKEN): _REFRESH_TOKEN_SELECTOR,
                    vol.Required(
                        CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL
                    ): _scan_interval_selector(),
                }
            ),
            errors=errors,
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Handle re-authentication when the token gets rejected."""
        if entry_data.get(CONF_EMAIL):
            return await self.async_step_reauth_password()
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_password(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the password again; the email is the one the entry signed in with."""
        entry = self._get_reauth_entry()
        email = entry.data.get(CONF_EMAIL, "")
        errors: dict[str, str] = {}
        if user_input is not None:
            self._sign_in_input = {**user_input, CONF_EMAIL: email}
            result, error = await self._async_sign_in_with(self._sign_in_input)
            if result is not None:
                return result
            errors["base"] = error or "cannot_connect"
        return self.async_show_form(
            step_id="reauth_password",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): _PASSWORD_SELECTOR}),
            description_placeholders={"email": email, "detail": self._detail},
            errors=errors,
        )

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask the user for a new refresh token."""
        errors: dict[str, str] = {}
        if user_input is not None:
            token_json, error = await self._async_validate_token(
                user_input[CONF_REFRESH_TOKEN]
            )
            if error:
                errors["base"] = error
            else:
                entry = self._get_reauth_entry()
                unique_id, error = _check_entry_account(self.hass, entry, token_json)
                if error:
                    errors["base"] = error
                else:
                    kwargs: dict[str, Any] = {}
                    if unique_id:
                        kwargs["unique_id"] = unique_id
                    return self.async_update_reload_and_abort(
                        entry,
                        data={**entry.data, CONF_TOKEN: token_json},
                        **kwargs,
                    )

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {vol.Required(CONF_REFRESH_TOKEN): _REFRESH_TOKEN_SELECTOR}
            ),
            errors=errors,
        )


class GlovoOptionsFlow(_ValidatedTokenMixin, OptionsFlow):
    """Handle Glovo options: scan interval and optional refresh token change."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the options."""
        errors: dict[str, str] = {}
        current_interval = self.config_entry.options.get(
            CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
        )

        if user_input is not None:
            refresh_token = (user_input.get(CONF_REFRESH_TOKEN) or "").strip()
            if refresh_token:
                token_json, error = await self._async_validate_token(refresh_token)
                if error:
                    errors["base"] = error
                else:
                    unique_id, error = _check_entry_account(
                        self.hass, self.config_entry, token_json
                    )
                    if error:
                        errors["base"] = error
                    else:
                        kwargs: dict[str, Any] = {}
                        if unique_id:
                            kwargs["unique_id"] = unique_id
                        self.hass.config_entries.async_update_entry(
                            self.config_entry,
                            data={**self.config_entry.data, CONF_TOKEN: token_json},
                            **kwargs,
                        )
            if not errors:
                return self.async_create_entry(
                    data={CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL])}
                )

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_SCAN_INTERVAL, default=current_interval
                    ): _scan_interval_selector(),
                    vol.Optional(CONF_REFRESH_TOKEN): _REFRESH_TOKEN_SELECTOR,
                }
            ),
            errors=errors,
        )

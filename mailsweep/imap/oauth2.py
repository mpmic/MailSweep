"""OAuth2 helpers for Gmail (XOAUTH2) and Outlook (MSAL)."""
from __future__ import annotations

import json
import logging
from typing import Any, Callable

from mailsweep.utils.keyring_store import get_token, set_token

logger = logging.getLogger(__name__)

# ── Gmail ─────────────────────────────────────────────────────────────────────

GMAIL_SCOPES = [
    "https://mail.google.com/",
]

GMAIL_TOKEN_KEY_PREFIX = "gmail"


def authorize_gmail(username: str, client_id: str, client_secret: str) -> str | None:
    """
    Run the Google OAuth2 installed-app desktop flow.
    Opens the browser for consent; returns the access token on success.
    Stores credentials in keyring for future sessions.
    """
    try:
        from google_auth_oauthlib.flow import InstalledAppFlow

        client_config = {
            "installed": {
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uris": ["urn:ietf:wg:oauth:2.0:oob", "http://localhost"],
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        }
        flow = InstalledAppFlow.from_client_config(client_config, GMAIL_SCOPES)
        creds = flow.run_local_server(port=0)

        token_data = {
            "token": creds.token,
            "refresh_token": creds.refresh_token,
            "token_uri": creds.token_uri,
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
            "scopes": list(creds.scopes or GMAIL_SCOPES),
        }
        set_token(f"{GMAIL_TOKEN_KEY_PREFIX}:{username}", json.dumps(token_data))
        return creds.token

    except Exception as exc:
        logger.error("Gmail authorization failed: %s", exc)
        return None


def get_gmail_access_token(username: str) -> str | None:
    """Return a valid Gmail access token, refreshing if needed."""
    try:
        import google.auth.transport.requests
        from google.oauth2.credentials import Credentials

        raw = get_token(f"{GMAIL_TOKEN_KEY_PREFIX}:{username}")
        if not raw:
            return None

        data: dict[str, Any] = json.loads(raw)
        creds = Credentials(
            token=data.get("token"),
            refresh_token=data.get("refresh_token"),
            token_uri=data.get("token_uri", "https://oauth2.googleapis.com/token"),
            client_id=data.get("client_id"),
            client_secret=data.get("client_secret"),
            scopes=data.get("scopes", GMAIL_SCOPES),
        )

        if creds.expired and creds.refresh_token:
            request = google.auth.transport.requests.Request()
            creds.refresh(request)
            # Persist refreshed token
            data["token"] = creds.token
            set_token(f"{GMAIL_TOKEN_KEY_PREFIX}:{username}", json.dumps(data))

        return creds.token

    except Exception as exc:
        logger.warning("get_gmail_access_token failed: %s", exc)
        return None


# ── Outlook / Microsoft ────────────────────────────────────────────────────────

OUTLOOK_AUTHORITY = "https://login.microsoftonline.com/common"
# Personal Microsoft accounts sign in through the /consumers endpoint. It works
# whether the app registration allows "personal accounts only" or "any
# organizational directory and personal accounts"; /common only works with the
# latter and otherwise fails with a bare server_error.
OUTLOOK_CONSUMERS_AUTHORITY = "https://login.microsoftonline.com/consumers"
_CONSUMER_DOMAINS = ("outlook.", "hotmail.", "live.", "msn.com", "passport.com", "windowslive.com")

# Keys never written to the log.
_SECRET_KEYS = {"access_token", "refresh_token", "id_token", "code", "client_info"}
# outlook.office.com works for both Microsoft 365 and personal Outlook.com/Hotmail/Live accounts
# Do not list offline_access: MSAL adds it itself (so a refresh token is
# returned) and rejects it as a "reserved" scope if passed explicitly.
OUTLOOK_SCOPES = ["https://outlook.office.com/IMAP.AccessAsUser.All"]
OUTLOOK_TOKEN_KEY_PREFIX = "outlook"


def outlook_authority_for(username: str) -> str:
    """Return the sign-in endpoint for this address (consumers for personal accounts)."""
    domain = username.rsplit("@", 1)[-1].lower()
    if any(domain.startswith(d) or domain == d for d in _CONSUMER_DOMAINS):
        return OUTLOOK_CONSUMERS_AUTHORITY
    return OUTLOOK_AUTHORITY


def _safe(result: dict | None) -> dict:
    return {k: v for k, v in (result or {}).items() if k not in _SECRET_KEYS}


def authorize_outlook(
    username: str,
    client_id: str,
    on_device_code: Callable[[str, str], None] | None = None,
) -> str | None:
    """
    Sign in to Outlook/Office365 and store the tokens.

    Tries the browser flow (redirect to http://localhost) first. If Microsoft
    answers with a bare ``server_error`` -- seen with personal accounts -- and
    ``on_device_code`` is given, falls back to the device-code flow: the
    callback receives (verification_uri, user_code) to show to the user.

    Returns the access token; raises RuntimeError with the reason on failure.
    """
    import msal

    authority = outlook_authority_for(username)
    logger.info("Outlook OAuth2: signing in %s via %s", username, authority)
    app = msal.PublicClientApplication(client_id, authority=authority)
    # Redirect is http://localhost:<random port>; give up after 5 minutes instead of hanging forever.
    result = app.acquire_token_interactive(
        scopes=OUTLOOK_SCOPES, login_hint=username, timeout=300,
    )

    if _failed(result) and (result or {}).get("error") == "server_error" and on_device_code:
        logger.warning("Browser sign-in returned %s; trying device-code sign-in", _safe(result))
        result = _device_code_sign_in(app, on_device_code)

    if _failed(result):
        logger.error("MSAL sign-in failed: %s", _safe(result))
        err = (result or {}).get("error", "no response (timed out or browser closed)")
        desc = (result or {}).get("error_description") or ""
        hint = ""
        if err == "server_error" and not desc:
            hint = (
                "\n\nMicrosoft gave no details. Check the Azure app registration:\n"
                "• Supported account types must include personal Microsoft accounts\n"
                "• Authentication → Mobile and desktop applications → http://localhost\n"
                "• Allow public client flows = Yes\n"
                "• Client ID is the Application (client) ID, not the Directory (tenant) ID"
            )
        raise RuntimeError(f"{err}: {desc}{hint}".rstrip(": "))

    token_data = {
        "access_token": result["access_token"],
        "refresh_token": result.get("refresh_token"),
        "client_id": client_id,
        "authority": authority,
    }
    set_token(f"{OUTLOOK_TOKEN_KEY_PREFIX}:{username}", json.dumps(token_data))
    logger.info("Outlook OAuth2: authorized %s (scopes: %s)", username, result.get("scope"))
    return result["access_token"]


def _failed(result: dict | None) -> bool:
    return not result or "error" in result or "access_token" not in result


def _device_code_sign_in(app, on_device_code: Callable[[str, str], None]) -> dict:
    """Device-code flow: user enters a short code at microsoft.com/devicelogin.

    Needs "Allow public client flows = Yes" on the app registration.
    Blocks until the user finishes or the code expires (~15 minutes).
    """
    flow = app.initiate_device_flow(scopes=OUTLOOK_SCOPES)
    if "user_code" not in flow:
        return flow  # carries error / error_description
    logger.info("Outlook OAuth2: device code issued, waiting for sign-in at %s",
                flow.get("verification_uri"))
    on_device_code(flow["verification_uri"], flow["user_code"])
    return app.acquire_token_by_device_flow(flow)


def get_outlook_access_token(username: str) -> str | None:
    """Return a valid Outlook access token, refreshing via MSAL cache if possible."""
    try:
        import msal

        raw = get_token(f"{OUTLOOK_TOKEN_KEY_PREFIX}:{username}")
        if not raw:
            return None

        data: dict[str, Any] = json.loads(raw)
        client_id = data.get("client_id", "")
        refresh_token = data.get("refresh_token")

        if not refresh_token:
            return data.get("access_token")

        authority = data.get("authority") or outlook_authority_for(username)
        app = msal.PublicClientApplication(client_id, authority=authority)
        result = app.acquire_token_by_refresh_token(refresh_token, scopes=OUTLOOK_SCOPES)

        if "error" in result:
            logger.warning("MSAL refresh failed: %s — %s",
                           result.get("error"), result.get("error_description"))
            return None

        data["access_token"] = result["access_token"]
        if "refresh_token" in result:
            data["refresh_token"] = result["refresh_token"]
        set_token(f"{OUTLOOK_TOKEN_KEY_PREFIX}:{username}", json.dumps(data))
        return result["access_token"]

    except Exception as exc:
        logger.warning("get_outlook_access_token failed: %s", exc)
        return None

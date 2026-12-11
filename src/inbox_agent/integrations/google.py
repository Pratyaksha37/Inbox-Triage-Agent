"""Small Google REST clients with injected transport and explicit scope checks.

The default transport is intentionally absent. Live OAuth and HTTPS wiring can be added
without allowing untested network behavior into the fixture test suite.
"""

import http.client
import json
import os
import re
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import certifi

from inbox_agent.integrations.account import (
    CALENDAR_EVENTS,
    GMAIL_READONLY,
    AccountConfig,
    load_account_config,
)
from inbox_agent.integrations.calendar import CalendarAction, CalendarPolicy


class JsonTransport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]: ...


class AuthRequiredError(ValueError):
    """The owner must re-authorize; callers should preserve stored data."""


class AmbiguousOutcome(RuntimeError):
    """The request may have been applied remotely (timeout after send, reset, 5xx)."""


class DefinitelyNotAppliedError(ValueError):
    """The request was definitely not applied (DNS, refused, TLS before send, 4xx, 429)."""

    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class CalendarConflictError(DefinitelyNotAppliedError):
    """HTTP 409 or 412 conflict from Google Calendar."""


class CalendarMappingStore(Protocol):
    def calendar_event_ids(self) -> set[str]: ...

    def commitment_for_calendar_event(self, event_id: str) -> str | None: ...

    def upsert_calendar_mapping(self, commitment_id: str, event_id: str, etag: str) -> None: ...

    def remove_calendar_mapping(self, event_id: str) -> None: ...

    def get_calendar_mapping(self, commitment_id: str) -> tuple[str, str] | None: ...


def _http_status_is(error: Exception, status: int) -> bool:
    """Match a google_http_NNN error whether or not Google's reason is appended."""
    return str(error).split(":", 1)[0] == f"google_http_{status}"


def _google_error_reason(payload: Any) -> str | None:
    """Google's machine-readable reason (e.g. insufficientPermissions); never free text."""
    error = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(error, dict):
        return None
    errors = error.get("errors")
    candidates = (
        [errors[0].get("reason")]
        if isinstance(errors, list) and errors and isinstance(errors[0], dict)
        else []
    )
    candidates.append(error.get("status"))
    for value in candidates:
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z_]{1,64}", value):
            return value
    return None


def classify_response(method: str, status: int, raw: bytes) -> dict[str, Any]:
    """Map a complete HTTP response to a result or an outcome class.

    Shared by the real transport and the in-process fake so both enforce identical rules.
    Outcome classes (see docs/architecture.md, "Write outcome classes"):
      2xx                      -> success (parsed JSON)
      401/403 invalid_grant    -> AuthRequiredError (nothing applied)
      409, 412                 -> CalendarConflictError (definitely not applied)
      429                      -> DefinitelyNotAppliedError, retryable
      other 4xx                -> DefinitelyNotAppliedError, not retryable
      5xx                      -> AmbiguousOutcome (may have been applied)
      unparseable 2xx on write -> AmbiguousOutcome
    """
    error_payload: Any = {}
    if status >= 400:
        try:
            error_payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            error_payload = {}
    if status in {401, 403}:
        error_text = json.dumps(error_payload).casefold()
        if "invalid_grant" in error_text or "revoked" in error_text:
            raise AuthRequiredError("auth_required")
    if status in {409, 412}:
        raise CalendarConflictError(f"google_http_{status}", status=status)
    if status == 429:
        raise DefinitelyNotAppliedError("google_http_429", status=429, retryable=True)
    if 400 <= status < 500:
        reason = _google_error_reason(error_payload)
        message = f"google_http_{status}:{reason}" if reason else f"google_http_{status}"
        raise DefinitelyNotAppliedError(message, status=status, retryable=False)
    if status >= 500:
        raise AmbiguousOutcome(f"google_http_{status}")
    try:
        result = json.loads(raw) if raw else {}
    except json.JSONDecodeError as error:
        if method == "GET":
            raise ValueError("google_invalid_response") from error
        raise AmbiguousOutcome("google_invalid_response_after_send") from error
    if not isinstance(result, dict):
        if method == "GET":
            raise ValueError("google_invalid_response")
        raise AmbiguousOutcome("google_invalid_response_after_send")
    return result


@dataclass
class GoogleHttpsTransport:
    """Fixed-destination transport for Gmail or Calendar REST calls."""

    service: str
    token: "OAuthToken | None" = None
    timeout_seconds: float = 30.0
    base_url: str | None = None

    def __post_init__(self) -> None:
        if self.service not in {"gmail", "calendar"} or self.token is None:
            raise ValueError("invalid_google_transport_configuration")
        if self.base_url is not None:
            parsed = urllib.parse.urlsplit(self.base_url)
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                raise ValueError("invalid_google_transport_configuration")

    @property
    def host(self) -> str:
        if self.base_url is not None:
            parsed = urllib.parse.urlsplit(self.base_url)
            return f"{parsed.hostname}:{parsed.port or 80}"
        return "gmail.googleapis.com" if self.service == "gmail" else "www.googleapis.com"

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if not path.startswith(("/gmail/v1/", "/calendar/v3/")) or ".." in path:
            raise ValueError("invalid_google_api_path")
        if method not in {"GET", "POST", "PATCH", "DELETE"}:
            raise ValueError("unsupported_google_method")
        token = self.token
        if token is None:
            raise ValueError("oauth_token_required")
        query_text = ""
        if query:
            from urllib.parse import urlencode

            query_text = "?" + urlencode(query)
        if self.base_url is not None:
            parsed = urllib.parse.urlsplit(self.base_url)
            connection: http.client.HTTPConnection = http.client.HTTPConnection(
                parsed.hostname or "127.0.0.1",
                parsed.port or 80,
                timeout=self.timeout_seconds,
            )
        else:
            connection = http.client.HTTPSConnection(
                self.host,
                timeout=self.timeout_seconds,
                context=ssl.create_default_context(cafile=certifi.where()),
            )
        req_headers = {
            "Authorization": f"Bearer {token.access_token}",
            "Content-Type": "application/json",
        }
        if headers:
            req_headers.update(headers)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            try:
                connection.connect()
            except (OSError, TimeoutError, ssl.SSLError) as error:
                raise DefinitelyNotAppliedError(
                    f"transport_connect:{type(error).__name__}", retryable=True
                ) from error
            try:
                connection.request(method, path + query_text, payload, req_headers)
            except (OSError, TimeoutError, http.client.HTTPException) as error:
                raise AmbiguousOutcome(f"transport_request:{type(error).__name__}") from error
            try:
                response = connection.getresponse()
                sock = getattr(connection, "sock", None)
                if sock is not None:
                    sock.settimeout(self.timeout_seconds)
                if response.status in {301, 302, 303, 307, 308}:
                    raise DefinitelyNotAppliedError(
                        "google_redirect_rejected", status=response.status
                    )
                raw = response.read(2 * 1024 * 1024 + 1)
            except TimeoutError as error:
                raise AmbiguousOutcome("read_timeout_after_send") from error
            except (
                ConnectionResetError,
                BrokenPipeError,
                http.client.RemoteDisconnected,
                http.client.IncompleteRead,
            ) as error:
                raise AmbiguousOutcome(f"transport_after_send:{type(error).__name__}") from error
            except (OSError, http.client.HTTPException) as error:
                raise AmbiguousOutcome(f"transport_after_send:{type(error).__name__}") from error
            if len(raw) > 2 * 1024 * 1024:
                if method == "GET":
                    raise ValueError("google_response_too_large")
                raise AmbiguousOutcome("google_response_too_large_after_send")
            return classify_response(method, response.status, raw)
        except (AmbiguousOutcome, DefinitelyNotAppliedError, AuthRequiredError, TimeoutError):
            raise
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as error:
            raise ValueError("google_transport_failed") from error
        finally:
            connection.close()


@dataclass(frozen=True)
class OAuthToken:
    access_token: str
    scopes: frozenset[str]
    account_email: str
    expires_at: int | None = None


def _refresh_access_token(
    payload: dict[str, Any], account_email: str, scope: str
) -> tuple[str, int]:
    """Refresh an expired access token using the refresh token held in Keychain."""
    client_id = payload.get("client_id")
    client_secret = payload.get("client_secret")
    token_uri = payload.get("token_uri", "https://oauth2.googleapis.com/token")
    if not all(isinstance(value, str) and value for value in (client_id, client_secret)):
        raise ValueError("oauth_token_expired")
    if token_uri != "https://oauth2.googleapis.com/token":
        raise ValueError("oauth_token_refresh_endpoint_rejected")
    try:
        import keyring

        refresh_token = keyring.get_password("inbox-agent", f"{account_email}:{scope}")
    except (ImportError, OSError):
        refresh_token = None
    if not refresh_token:
        raise ValueError("oauth_token_expired")
    form = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode()
    request = urllib.request.Request(
        token_uri,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=15, context=ssl.create_default_context(cafile=certifi.where())
        ) as response:
            result = json.loads(response.read(65536))
    except urllib.error.HTTPError as error:
        if error.code in (400, 401):
            raise AuthRequiredError("auth_required") from None
        raise ValueError("oauth_refresh_failed") from None
    except (OSError, json.JSONDecodeError):
        raise ValueError("oauth_refresh_failed") from None
    access_token = result.get("access_token")
    expires_in = result.get("expires_in", 3600)
    if not isinstance(access_token, str) or not access_token or not isinstance(expires_in, int):
        raise ValueError("oauth_refresh_failed")
    return access_token, int(time.time()) + max(60, expires_in)


def load_oauth_token(
    path: Path, config: AccountConfig, *, required_scopes: frozenset[str] | None = None
) -> OAuthToken:
    if not path.is_file():
        raise ValueError("oauth_token_missing")
    mode = path.stat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise ValueError("oauth_token_permissions_must_be_private")
    try:
        payload = json.loads(path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("oauth_token_invalid") from None
    if not isinstance(payload, dict):
        raise ValueError("oauth_token_invalid")
    token = payload.get("access_token")
    scopes = payload.get("scopes")
    account = payload.get("account_email")
    if (
        not isinstance(token, str)
        or not token
        or len(token) > 4096
        or not isinstance(scopes, list)
        or not all(isinstance(s, str) for s in scopes)
        or not isinstance(account, str)
        or account.casefold() != config.owner_email
    ):
        raise ValueError("oauth_token_invalid")
    required = required_scopes or frozenset({GMAIL_READONLY, CALENDAR_EVENTS})
    if set(scopes) != set(required):
        raise ValueError("oauth_token_scope_escalation")
    expires_at = payload.get("expires_at")
    if expires_at is not None and not isinstance(expires_at, int):
        raise ValueError("oauth_token_invalid")
    if expires_at is not None and expires_at <= int(time.time()):
        scope_name = "gmail" if required == frozenset({GMAIL_READONLY}) else "calendar"
        try:
            token, expires_at = _refresh_access_token(payload, config.owner_email, scope_name)
        except AuthRequiredError:
            payload["last_refresh_result"] = "invalid_grant"
            payload["last_refresh_at"] = int(time.time())
            path.write_text(json.dumps(payload))
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
            raise
        except ValueError as err:
            payload["last_refresh_result"] = str(err) or "refresh_failed"
            payload["last_refresh_at"] = int(time.time())
            path.write_text(json.dumps(payload))
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
            raise
        payload["access_token"] = token
        payload["expires_at"] = expires_at
        payload["last_refresh_result"] = "refreshed"
        payload["last_refresh_at"] = int(time.time())
        if "authorized_at" not in payload:
            payload["authorized_at"] = int(time.time())
        path.write_text(json.dumps(payload))
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return OAuthToken(token, frozenset(scopes), account.casefold(), expires_at)


def inspect_token_status(path: Path) -> dict[str, Any]:
    """Return non-secret token metadata (age, scopes, last refresh result, 7-day hint)."""
    if not path.is_file():
        return {
            "present": False,
            "scopes": [],
            "token_age_seconds": None,
            "last_refresh_result": "missing",
            "seven_day_testing_expiry": False,
        }
    try:
        payload = json.loads(path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {
            "present": True,
            "scopes": [],
            "token_age_seconds": None,
            "last_refresh_result": "invalid_json",
            "seven_day_testing_expiry": False,
        }
    now_ts = int(time.time())
    authorized_at = payload.get("authorized_at")
    if not isinstance(authorized_at, int):
        authorized_at = int(path.stat().st_mtime)
    age_seconds = max(0, now_ts - authorized_at)
    last_refresh_result = str(payload.get("last_refresh_result") or "never_refreshed")
    seven_day = last_refresh_result == "invalid_grant" and (5 * 86400 <= age_seconds <= 9 * 86400)
    scopes = payload.get("scopes") if isinstance(payload.get("scopes"), list) else []
    return {
        "present": True,
        "scopes": sorted(str(s) for s in scopes),
        "token_age_seconds": age_seconds,
        "last_refresh_result": last_refresh_result,
        "seven_day_testing_expiry": seven_day,
    }


@dataclass
class GmailReadonlyClient:
    transport: JsonTransport
    token: OAuthToken

    def __post_init__(self) -> None:
        if GMAIL_READONLY not in self.token.scopes:
            raise ValueError("gmail_readonly_scope_required")

    def get_profile(self) -> dict[str, Any]:
        return self.transport.request("GET", "/gmail/v1/users/me/profile")

    def list_message_ids(self, *, query: str = "", page_token: str | None = None) -> dict[str, Any]:
        params = {"maxResults": "100"}
        if query:
            params["q"] = query
        if page_token:
            params["pageToken"] = page_token
        return self.transport.request("GET", "/gmail/v1/users/me/messages", query=params)

    def list_since(self, history_id: str, *, query: str = "", limit: int = 100) -> dict[str, Any]:
        if not history_id or not history_id.isdigit() or not 1 <= limit <= 100:
            raise ValueError("invalid_history_sync_request")
        try:
            return self.transport.request(
                "GET", "/gmail/v1/users/me/history", query={"startHistoryId": history_id}
            )
        except (ValueError, DefinitelyNotAppliedError) as error:
            if not _http_status_is(error, 404):
                raise
            # Gmail has expired the cursor: bounded full resync is the safe fallback.
            return self.list_message_ids(query=query, page_token=None) | {"full_resync": True}

    def read_message(self, message_id: str) -> dict[str, Any]:
        if (
            not message_id
            or len(message_id) > 256
            or not message_id.isalnum()
            and "-" not in message_id
        ):
            raise ValueError("invalid_gmail_message_id")
        return self.transport.request(
            "GET", f"/gmail/v1/users/me/messages/{message_id}", query={"format": "raw"}
        )

    def read_message_headers(self, message_id: str) -> dict[str, str]:
        """From/Subject only (format=metadata), for listing mail too large to download."""
        if not message_id or len(message_id) > 256 or not message_id.replace("-", "").isalnum():
            raise ValueError("invalid_gmail_message_id")
        payload = self.transport.request(
            "GET",
            f"/gmail/v1/users/me/messages/{message_id}",
            query={"format": "metadata", "metadataHeaders": "From,Subject"},
        )
        headers = payload.get("payload", {}).get("headers", [])
        found: dict[str, str] = {}
        for header in headers if isinstance(headers, list) else []:
            if isinstance(header, dict) and isinstance(header.get("value"), str):
                found[str(header.get("name", "")).casefold()] = header["value"]
        return {"from": found.get("from", ""), "subject": found.get("subject", "")}


def _send_request(
    transport: JsonTransport,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    query: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    import inspect

    sig = inspect.signature(transport.request)
    if "headers" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    ):
        return transport.request(method, path, body=body, query=query, headers=headers)
    return transport.request(method, path, body=body, query=query)


@dataclass
class CalendarClient:
    transport: JsonTransport
    token: OAuthToken
    mapped_event_ids: set[str]
    mapping_store: CalendarMappingStore | None = None
    calendar_id: str = "primary"

    def __post_init__(self) -> None:
        if CALENDAR_EVENTS not in self.token.scopes:
            raise ValueError("calendar_events_scope_required")
        if not self.calendar_id or "/" in self.calendar_id or ".." in self.calendar_id:
            raise ValueError("invalid_calendar_id")
        if self.mapping_store is not None:
            self.mapped_event_ids.update(self.mapping_store.calendar_event_ids())

    def _events_path(self, event_id: str | None = None) -> str:
        base = f"/calendar/v3/calendars/{self.calendar_id}/events"
        return f"{base}/{event_id}" if event_id else base

    def get_primary_timezone(self) -> str | None:
        # calendars/{id} metadata needs a broader scope than calendar.events; the events list
        # is allowed with calendar.events and carries the calendar's time zone.
        info = _send_request(self.transport, "GET", self._events_path(), query={"maxResults": "1"})
        tz = info.get("timeZone")
        return str(tz) if isinstance(tz, str) and tz else None

    def list_events(self, *, sync_token: str | None = None) -> dict[str, Any]:
        query = {"showDeleted": "false", "singleEvents": "false"}
        if sync_token:
            query["syncToken"] = sync_token
        return _send_request(self.transport, "GET", self._events_path(), query=query)

    def list_events_window(
        self, *, start: datetime, end: datetime, page_token: str | None = None
    ) -> dict[str, Any]:
        if start.tzinfo is None or end.tzinfo is None or end <= start:
            raise ValueError("invalid_calendar_window")
        query = {
            "timeMin": start.isoformat(),
            "timeMax": end.isoformat(),
            "showDeleted": "false",
            "singleEvents": "true",
            "maxResults": "2500",
        }
        if page_token:
            query["pageToken"] = page_token
        return _send_request(self.transport, "GET", self._events_path(), query=query)

    @staticmethod
    def deterministic_event_id(idempotency_key: str) -> str:
        if not idempotency_key:
            raise ValueError("idempotency_key_required")
        import hashlib

        return hashlib.sha256(f"inbox-planner:{idempotency_key}".encode()).hexdigest()[:40]

    def lookup_event(self, event_id: str) -> dict[str, Any] | None:
        try:
            result = _send_request(self.transport, "GET", self._events_path(event_id))
        except (ValueError, DefinitelyNotAppliedError) as error:
            if _http_status_is(error, 404):
                return None
            raise
        return result if isinstance(result, dict) else None

    @staticmethod
    def _is_ours(event: dict[str, Any], action_id: str | None = None) -> bool:
        private = (
            event.get("extendedProperties", {}).get("private", {})
            if isinstance(event.get("extendedProperties"), dict)
            else {}
        )
        if not isinstance(private, dict) or private.get("inboxPlannerManaged") != "true":
            return False
        if action_id is not None and private.get("actionId") != action_id:
            return False
        return True

    @staticmethod
    def _sanitize_write_body(event: dict[str, Any] | None, *, action_id: str) -> dict[str, Any]:
        if event is not None and "attendees" in event:
            raise ValueError("attendees_prohibited")
        raw = event or {}
        body: dict[str, Any] = {}
        if "summary" in raw:
            if not isinstance(raw["summary"], str):
                raise ValueError("invalid_calendar_summary")
            body["summary"] = raw["summary"]
        for key in ("start", "end"):
            if key in raw:
                value = raw[key]
                if isinstance(value, str):
                    parsed_time = datetime.fromisoformat(value)
                    if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
                        raise ValueError("invalid_calendar_time")
                    value = {"dateTime": value}
                if (
                    not isinstance(value, dict)
                    or not set(value).issubset({"date", "dateTime", "timeZone"})
                    or not all(isinstance(item, str) for item in value.values())
                ):
                    raise ValueError("invalid_calendar_time")
                body[key] = dict(value)
        body["status"] = "tentative"
        body["transparency"] = "transparent"
        overrides = (
            raw.get("reminders", {}).get("overrides", [])
            if isinstance(raw.get("reminders"), dict)
            else []
        )
        if not isinstance(overrides, list) or any(
            not isinstance(item, dict)
            or set(item) != {"method", "minutes"}
            or item["method"] not in {"email", "popup"}
            or not isinstance(item["minutes"], int)
            or isinstance(item["minutes"], bool)
            or not 0 <= item["minutes"] <= 40320
            for item in overrides
        ):
            raise ValueError("invalid_calendar_reminders")
        body["reminders"] = {"useDefault": False, "overrides": [dict(item) for item in overrides]}
        body["extendedProperties"] = {
            "private": {"inboxPlannerManaged": "true", "actionId": action_id}
        }
        return body

    def execute(
        self, action: CalendarAction, event: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        CalendarPolicy.validate(action, self.mapped_event_ids)
        if action.action_type == "create":
            body = self._sanitize_write_body(event, action_id=action.idempotency_key)
            event_id = self.deterministic_event_id(action.idempotency_key)
            body["id"] = event_id
            try:
                result = _send_request(
                    self.transport,
                    "POST",
                    self._events_path(),
                    body=body,
                    query={"sendUpdates": "none"},
                )
            except (ValueError, CalendarConflictError) as error:
                if not _http_status_is(error, 409):
                    raise
                existing = self.lookup_event(event_id)
                is_mapped = event_id in self.mapped_event_ids or (
                    self.mapping_store is not None
                    and self.mapping_store.commitment_for_calendar_event(event_id) is not None
                )
                if existing is None or (
                    not is_mapped and not self._is_ours(existing, action.idempotency_key)
                ):
                    raise ValueError("calendar_409_not_ours") from None
                if not self._is_ours(existing):
                    raise ValueError("calendar_409_not_ours") from None
                result = existing
            returned_id = result.get("id")
            if not isinstance(returned_id, str):
                raise ValueError("calendar_create_missing_event_id")
            self.mapped_event_ids.add(returned_id)
            if self.mapping_store is not None:
                etag = result.get("etag")
                if not isinstance(etag, str):
                    raise ValueError("calendar_create_missing_etag")
                self.mapping_store.upsert_calendar_mapping(action.commitment_id, returned_id, etag)
            return result
        if action.action_type in {"undo_create", "delete_own"}:
            if_match = {"If-Match": action.current_etag} if action.current_etag else None
            try:
                result = _send_request(
                    self.transport,
                    "DELETE",
                    self._events_path(action.event_id),
                    query={"sendUpdates": "none"},
                    headers=if_match,
                )
            except (ValueError, CalendarConflictError) as error:
                if _http_status_is(error, 412):
                    raise CalendarConflictError("calendar_etag_conflict", status=412) from None
                raise
            self.mapped_event_ids.discard(action.event_id or "")
            if self.mapping_store is not None and action.event_id:
                self.mapping_store.remove_calendar_mapping(action.event_id)
            return result
        if self.mapping_store is not None:
            mapping = self.mapping_store.get_calendar_mapping(action.commitment_id)
            if mapping is None or mapping[0] != action.event_id:
                raise ValueError("event_not_locally_managed")
            if mapping[1] != action.recorded_etag:
                raise CalendarConflictError("calendar_etag_conflict", status=412)
        body = self._sanitize_write_body(event, action_id=action.idempotency_key)
        if_match = {"If-Match": action.current_etag} if action.current_etag else None
        try:
            result = _send_request(
                self.transport,
                "PATCH",
                self._events_path(action.event_id),
                body=body,
                query={"sendUpdates": "none"},
                headers=if_match,
            )
        except (ValueError, CalendarConflictError) as error:
            if _http_status_is(error, 412):
                raise CalendarConflictError("calendar_etag_conflict", status=412) from None
            raise
        if self.mapping_store is not None and action.event_id:
            etag = result.get("etag")
            if isinstance(etag, str):
                self.mapping_store.upsert_calendar_mapping(
                    action.commitment_id, action.event_id, etag
                )
        return result


@dataclass(frozen=True)
class GoogleClients:
    """Authenticated clients constructed only from the local account binding."""

    config: AccountConfig
    token: OAuthToken
    calendar_token: OAuthToken | None
    gmail: GmailReadonlyClient
    calendar: CalendarClient | None


def load_live_google_clients(
    config: AccountConfig | None = None,
    mapping_store: CalendarMappingStore | None = None,
    *,
    include_calendar: bool = True,
) -> GoogleClients:
    """Build fixed-host clients after validating the local OAuth token."""

    account = config or load_account_config()
    token = load_oauth_token(
        account.token_path, account, required_scopes=frozenset({GMAIL_READONLY})
    )
    calendar_token = (
        load_oauth_token(
            account.calendar_token_path,
            account,
            required_scopes=frozenset({CALENDAR_EVENTS}),
        )
        if include_calendar
        else None
    )
    return GoogleClients(
        account,
        token,
        calendar_token,
        GmailReadonlyClient(GoogleHttpsTransport("gmail", token), token),
        CalendarClient(
            GoogleHttpsTransport("calendar", calendar_token),
            calendar_token,
            set(),
            mapping_store,
            calendar_id=os.environ.get("CALENDAR_TARGET_ID", "primary").strip() or "primary",
        )
        if calendar_token is not None
        else None,
    )

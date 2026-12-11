"""Local account configuration; OAuth credentials never live in this module."""

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from inbox_agent.storage import data_directory

OWNER_EMAIL = "owner@example.invalid"
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly"
CALENDAR_EVENTS = "https://www.googleapis.com/auth/calendar.events"


@dataclass(frozen=True)
class AccountConfig:
    owner_email: str
    timezone: str = "Asia/Kolkata"
    gmail_scopes: tuple[str, ...] = (GMAIL_READONLY,)
    calendar_scopes: tuple[str, ...] = (CALENDAR_EVENTS,)
    token_path: Path = field(default_factory=lambda: data_directory() / "gmail-token.json")
    calendar_token_path: Path = field(
        default_factory=lambda: data_directory() / "calendar-token.json"
    )
    allowed_senders: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not EMAIL.fullmatch(self.owner_email):
            raise ValueError("owner_email_invalid")
        if self.gmail_scopes != (GMAIL_READONLY,) or self.calendar_scopes != (CALENDAR_EVENTS,):
            raise ValueError("scope_escalation_rejected")
        for path in (self.token_path, self.calendar_token_path):
            if ".." in path.parts or (
                path.is_absolute() and not path.is_relative_to(data_directory())
            ):
                raise ValueError("token_path_must_be_local")


def _system_timezone() -> str:
    try:
        tz = datetime.now().astimezone().tzinfo
        key = getattr(tz, "key", None)
        if isinstance(key, str) and key:
            return key
    except OSError:
        pass
    return "Asia/Kolkata"


def load_account_config() -> AccountConfig:
    email = os.environ.get("INBOX_OWNER_EMAIL", "").strip().casefold()
    stored_tz = ""
    config_path = data_directory() / "account.json"
    if config_path.is_file():
        try:
            data = json.loads(config_path.read_text())
            if not isinstance(data, dict):
                raise ValueError("local_account_config_invalid")
            if not email:
                email = str(data.get("owner_email", "")).strip().casefold()
            stored_tz = str(data.get("timezone", "")).strip()
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise ValueError("local_account_config_invalid") from None
    email = email or OWNER_EMAIL
    timezone = os.environ.get("INBOX_OWNER_TIMEZONE", "").strip() or stored_tz or _system_timezone()
    raw_allowed = os.environ.get("ALLOWED_SENDERS", "").strip()
    allowed_senders = tuple(
        item.strip().casefold() for item in raw_allowed.split(",") if item.strip()
    )
    return AccountConfig(owner_email=email, timezone=timezone, allowed_senders=allowed_senders)


def save_account_config(owner_email: str, timezone: str) -> Path:
    """Persist resolved owner email and timezone to user data directory with mode 0600."""
    cfg = AccountConfig(owner_email=owner_email.strip().casefold(), timezone=timezone.strip())
    directory = data_directory()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    path = directory / "account.json"
    path.touch(mode=0o600, exist_ok=True)
    path.chmod(0o600)
    path.write_text(
        json.dumps({"owner_email": cfg.owner_email, "timezone": cfg.timezone}, sort_keys=True)
    )
    path.chmod(0o600)
    return path


def owner_for_gmail_sign_in(profile_email: str) -> str:
    """Bind the owner on the first Gmail sign-in; afterwards refuse any other account.

    A fresh install has only the synthetic placeholder owner, so the signed-in Gmail account
    becomes the owner. Once an owner is configured (account.json or INBOX_OWNER_EMAIL), a
    different account is refused so the wrong mailbox can never be authorized.
    """
    profile = profile_email.strip().casefold()
    if not profile:
        raise ValueError("gmail_profile_email_missing")
    config = load_account_config()
    if config.owner_email == OWNER_EMAIL:
        save_account_config(profile, config.timezone)
        return profile
    if profile != config.owner_email:
        raise ValueError("oauth_account_mismatch")
    return profile


def owner_for_calendar_sign_in() -> str:
    """Calendar tokens are bound to the owner established by the Gmail sign-in."""
    owner = load_account_config().owner_email
    if owner == OWNER_EMAIL:
        raise ValueError("authorize_gmail_first")
    return owner

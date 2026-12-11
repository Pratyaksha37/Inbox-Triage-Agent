"""Ingestion records contain untrusted data, never validated commitments."""

from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class AttachmentMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    filename: str | None
    content_type: str


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str  # SHA-256 of canonical email bytes; never trust Message-ID for identity.
    message_id: str | None
    thread_id: str
    received_at: AwareDatetime | None = None
    date_header: datetime | None = None  # Sender-controlled; never a receipt timestamp.
    headers: dict[str, str]
    authentication_results: tuple[str, ...] = ()  # Unverified fixture claims only.
    trust_level: Literal["T0"] = "T0"
    text_body: str = Field(repr=False, default="")
    html_body: str = Field(repr=False, default="")
    attachments: tuple[AttachmentMetadata, ...] = ()
    raw_hash: str
    sanitized_hash: str | None = None
    warnings: tuple[str, ...] = ()

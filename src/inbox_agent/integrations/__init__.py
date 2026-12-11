"""Explicit, least-privilege Gmail and Calendar integration contracts."""

from inbox_agent.integrations.account import AccountConfig, load_account_config
from inbox_agent.integrations.calendar import CalendarAction, CalendarPolicy
from inbox_agent.integrations.calendar_sync import CalendarReconciler
from inbox_agent.integrations.gmail_ingest import GmailIngestor
from inbox_agent.integrations.google import (
    CalendarClient,
    GmailReadonlyClient,
    GoogleClients,
    GoogleHttpsTransport,
    OAuthToken,
    load_live_google_clients,
    load_oauth_token,
)

__all__ = [
    "AccountConfig",
    "CalendarAction",
    "CalendarClient",
    "CalendarPolicy",
    "CalendarReconciler",
    "GmailReadonlyClient",
    "GmailIngestor",
    "GoogleClients",
    "GoogleHttpsTransport",
    "OAuthToken",
    "load_account_config",
    "load_live_google_clients",
    "load_oauth_token",
]

"""Local fixture ingestion. No credentials, network, or model calls."""

from inbox_agent.ingest.fixtures import IngestError, load_fixtures, parse_message

__all__ = ["IngestError", "load_fixtures", "parse_message"]

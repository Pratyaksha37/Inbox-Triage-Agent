"""Read-only reconciliation of Google Calendar against local ownership mappings."""

from dataclasses import dataclass
from datetime import date, datetime, time
from typing import Any
from zoneinfo import ZoneInfo

from inbox_agent.integrations.google import CalendarClient, CalendarMappingStore
from inbox_agent.planner.diff import CalendarEvent
from inbox_agent.scheduler import FixedBlock


@dataclass
class CalendarReconciler:
    client: CalendarClient
    mappings: CalendarMappingStore

    def read_owner_fixed_blocks(
        self, *, start: datetime, end: datetime, timezone: str
    ) -> list[FixedBlock]:
        """Read expanded busy intervals; private event content never enters the plan."""
        zone = ZoneInfo(timezone)
        result: list[FixedBlock] = []
        page_token: str | None = None
        while True:
            response = self.client.list_events_window(start=start, end=end, page_token=page_token)
            entries = response.get("items", [])
            if not isinstance(entries, list):
                raise ValueError("calendar_events_response_invalid")
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if entry.get("status") in {"cancelled", "canceled", "declined"}:
                    continue
                attendees = entry.get("attendees")
                if isinstance(attendees, list) and any(
                    isinstance(attendee, dict)
                    and attendee.get("self") is True
                    and attendee.get("responseStatus") == "declined"
                    for attendee in attendees
                ):
                    continue
                if entry.get("transparency") == "transparent":
                    continue
                first = entry.get("start")
                last = entry.get("end")
                if not isinstance(first, dict) or not isinstance(last, dict):
                    continue
                try:
                    if isinstance(first.get("date"), str) and isinstance(last.get("date"), str):
                        begins = datetime.combine(date.fromisoformat(first["date"]), time.min, zone)
                        ends = datetime.combine(date.fromisoformat(last["date"]), time.min, zone)
                    else:
                        begins = datetime.fromisoformat(first["dateTime"])
                        ends = datetime.fromisoformat(last["dateTime"])
                        if begins.tzinfo is None:
                            begins = begins.replace(
                                tzinfo=ZoneInfo(first.get("timeZone", timezone))
                            )
                        if ends.tzinfo is None:
                            ends = ends.replace(tzinfo=ZoneInfo(last.get("timeZone", timezone)))
                    if begins < ends and begins < end and ends > start:
                        result.append(FixedBlock(begins, ends, "owner-calendar-busy"))
                except (KeyError, TypeError, ValueError):
                    continue
            page_token = response.get("nextPageToken")
            if not isinstance(page_token, str) or not page_token:
                break
        return result

    def read_managed_events(self, *, sync_token: str | None = None) -> list[CalendarEvent]:
        response = self.client.list_events(sync_token=sync_token)
        entries = response.get("items", [])
        if not isinstance(entries, list):
            raise ValueError("calendar_events_response_invalid")
        owned = self.mappings.calendar_event_ids()
        result: list[CalendarEvent] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            event_id = entry.get("id")
            if not isinstance(event_id, str) or event_id not in owned:
                continue
            event = self._parse_owned_event(entry, event_id)
            if event is not None:
                result.append(event)
        return result

    def _parse_owned_event(self, entry: dict[str, Any], event_id: str) -> CalendarEvent | None:
        etag = entry.get("etag")
        summary = entry.get("summary")
        start = entry.get("start")
        end = entry.get("end")
        if (
            not isinstance(etag, str)
            or not isinstance(summary, str)
            or not isinstance(start, dict)
            or not isinstance(end, dict)
            or not isinstance(start.get("dateTime"), str)
            or not isinstance(end.get("dateTime"), str)
        ):
            return None
        commitment_id = self.mappings.commitment_for_calendar_event(event_id)
        if commitment_id is None:
            return None
        return CalendarEvent(
            event_id,
            commitment_id,
            summary,
            start["dateTime"],
            end["dateTime"],
            etag,
            True,
        )

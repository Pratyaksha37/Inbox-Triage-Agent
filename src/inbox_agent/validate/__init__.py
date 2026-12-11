"""Strict, deterministic validation. The reference time is always an explicit input."""

import json
import re
from datetime import UTC, date, datetime, timedelta
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

TITLE = re.compile(r"^[A-Za-z0-9 .,:;!?()&+'/_-]+$")
INSTRUCTIONS = re.compile(
    r"https?://|www\.|(?:javascript|data|file|mailto):|(?:[a-z0-9-]+\.)+[a-z]{2,}\b|ignore.{0,25}instructions|system\s*(?:prompt|message)|"
    r"approved by|approve.all|delete.{0,20}calendar|"
    r"bypass|execute|exfiltrat",
    re.I,
)


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["deadline", "event", "task", "reminder"]
    title: str = Field(min_length=1, max_length=80)
    due: str | None = None
    start: str | None = None
    end: str | None = None
    duration_estimate: int = 60
    priority: int = 3
    confidence: float = Field(default=0.5, ge=0, le=1)
    assumption: str | None = Field(default=None, max_length=160)
    relation: Literal["new", "reschedule", "cancel"] = "new"
    past_date: bool = False
    raw_date_phrase: str | None = Field(default=None, max_length=120)


class Extraction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    commitments: list[Candidate] = Field(max_length=20)


class ValidatedCommitment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    kind: Literal["deadline", "event", "task", "reminder"]
    title: str = Field(min_length=1, max_length=80)
    due: AwareDatetime | None
    start: AwareDatetime | None
    end: AwareDatetime | None
    duration_estimate: int = Field(ge=15, le=480)
    priority: int = Field(ge=1, le=4)
    confidence: float = Field(ge=0, le=1)
    assumption: str | None
    relation: Literal["new", "reschedule", "cancel"]
    source_message_ids: tuple[str, ...]
    flags: tuple[str, ...]


_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_MONTHS = {
    name: index + 1
    for index, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
    )
}
_NUMBERS = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}  # fmt: skip
_MONTH = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"
_COUNT = r"(\d{1,3}|" + "|".join(_NUMBERS) + r")"
_TIME = re.compile(
    r"(?P<day>.*?)(?:\s*(?:at|@|,)?\s*"
    r"(?P<time>noon|midnight|\d{1,2}(?::\d{2})?\s*[ap]\.?m\.?|\d{1,2}:\d{2}))?"
)
_EXTENSION = re.compile(
    r"^(?:(?:has been|have been|is|was|been)\s+)?"
    r"(?:extended|moved|pushed(?:\s+back)?|postponed|rescheduled|changed|shifted)"
    r"\s+(?:to|until|till)\s+"
)
_LEAD = re.compile(r"^(?:due\s+)?(?:by|on|before|until|till|no later than)\s+")
_RANGE = re.compile(
    r"(?:between\s+)?(.+?)\s*(?:\s(?:and|to|through|thru|until)\s|[-\u2013\u2014])\s*(.+)"
)


def _count(text: str) -> int:
    return int(text) if text.isdigit() else _NUMBERS[text]


def _clock(text: str | None) -> tuple[int, int] | None:
    if text is None:
        return None
    if text == "noon":
        return 12, 0
    if text == "midnight":
        return 23, 59
    match = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?\s*(?:([ap])\.?m\.?)?", text)
    if match is None:
        raise ValueError("unresolvable_date_phrase")
    hour, minute, half = int(match.group(1)), int(match.group(2) or 0), match.group(3)
    if half:
        if not 1 <= hour <= 12:
            raise ValueError("unresolvable_date_phrase")
        hour = hour % 12 + (12 if half == "p" else 0)
    if hour > 23 or minute > 59:
        raise ValueError("unresolvable_date_phrase")
    return hour, minute


def _day(text: str, today: date) -> date | None:
    """Resolve the day part of a phrase relative to the received day; None if not recognised."""
    weekday = today.weekday()
    if text in ("today", "eod", "end of day", "end of the day", "tonight", "this evening", "cob"):
        return today
    if text in ("tomorrow", "tmrw"):
        return today + timedelta(days=1)
    match = re.fullmatch(r"next\s+(" + "|".join(_WEEKDAYS) + r")", text)
    if match:
        target = _WEEKDAYS.index(match.group(1))
        offset = (target - weekday) % 7
        if offset == 0:
            offset = 7
        elif target >= weekday:
            offset += 7
        return today + timedelta(days=offset)
    match = re.fullmatch(r"(?:this\s+)?(" + "|".join(_WEEKDAYS) + r")", text)
    if match:
        return today + timedelta(days=(_WEEKDAYS.index(match.group(1)) - weekday) % 7)
    match = re.fullmatch(r"in\s+" + _COUNT + r"\s+(day|week)s?", text) or re.fullmatch(
        _COUNT + r"\s+(day|week)s?\s+from\s+(?:now|today)", text
    )
    if match:
        days = _count(match.group(1)) * (7 if match.group(2) == "week" else 1)
        return today + timedelta(days=days)
    if text in ("end of week", "end of the week", "eow", "this week"):
        return today + timedelta(days=(4 - weekday) % 7)
    if text == "next week":
        return today + timedelta(days=7 - weekday)
    if text in ("end of month", "end of the month", "eom"):
        first_next = (today.replace(day=1) + timedelta(days=32)).replace(day=1)
        return first_next - timedelta(days=1)
    match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})(?:\s+(?:eod|end of day))?", text)
    if match:
        return date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    month = day = year = None
    match = re.fullmatch(_MONTH + r"\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?", text)
    if match:
        month, day, year = match.group(1), match.group(2), match.group(3)
    match = match or re.fullmatch(
        r"(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?" + _MONTH + r"(?:,?\s+(\d{4}))?", text
    )
    if match and month is None:
        day, month, year = match.group(1), match.group(2), match.group(3)
    if month is not None and day is not None:
        resolved = date(int(year or today.year), _MONTHS[month], int(day))
        if year is None and resolved < today:
            resolved = resolved.replace(year=today.year + 1)
        return resolved
    return None


def _single(text: str, today: date) -> tuple[date, tuple[int, int] | None] | None:
    match = _TIME.fullmatch(text)
    if match is None:
        return None
    day_text = match.group("day").strip(" ,")
    clock = _clock(match.group("time"))
    resolved = _day(day_text, today) if day_text else None
    return (resolved, clock) if resolved is not None else None


def _localize(naive: datetime, zone: ZoneInfo) -> datetime:
    early = naive.replace(tzinfo=zone, fold=0)
    late = naive.replace(tzinfo=zone, fold=1)
    round_trip = early.astimezone(UTC).astimezone(zone).replace(tzinfo=None)
    if early.utcoffset() != late.utcoffset() or round_trip != naive:
        raise ValueError("ambiguous_or_nonexistent_local_time")
    return early


def resolve_date(
    value: str | None, now: datetime, zone: ZoneInfo
) -> tuple[datetime | None, str | None]:
    """Resolve an ISO value or a relative phrase against ``now`` (the email's received time).

    Relative phrases resolve deterministically in the owner's calendar zone and always return an
    assumption note naming the resolved date. Unrecognised phrases raise ValueError so the caller
    keeps the reader's structured guess.
    """
    if value is None:
        return None, None
    if len(value) > 80:
        raise ValueError("date_too_long")
    if re.match(r"\d{4}-\d{2}-\d{2}[T ]\d", value.strip()):
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return _localize(parsed, zone), f"Assumed timezone {zone.key}."
        return parsed, None
    today = now.astimezone(zone).date()
    text = " ".join(value.casefold().strip().rstrip(".").split())
    text = _LEAD.sub("", _EXTENSION.sub("", text))
    found = _single(text, today)
    label = text
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:\s+(?:eod|end of day))?", text):
        label = f"{text} (date-only deadline)"
    if found is None:
        match = _RANGE.fullmatch(text)
        if match is not None:
            found = _single(match.group(2).strip(), today)
            label = f"{text} (end of range)"
    if found is None:
        raise ValueError("unresolvable_date_phrase")
    day, clock = found
    hour, minute = clock or (17, 0)
    resolved = _localize(datetime(day.year, day.month, day.day, hour, minute), zone)
    return resolved, f"Assumed {label} = {resolved:%Y-%m-%d %H:%M} {zone.key}."


def validate_output(
    raw: str, *, message_id: str, now: datetime, timezone: str = "Asia/Kolkata"
) -> list[ValidatedCommitment]:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("reference_time_must_be_aware")
    if len(raw) > 65536:
        raise ValueError("response_too_large")
    extraction = Extraction.model_validate(json.loads(raw))
    try:
        zone = ZoneInfo(timezone)
    except ZoneInfoNotFoundError:
        raise ValueError("unknown_owner_timezone") from None
    try:
        horizon = now.replace(year=now.year + 2)
    except ValueError:
        horizon = now.replace(year=now.year + 2, day=28)
    result = []
    for item in extraction.commitments:
        if not TITLE.fullmatch(item.title) or INSTRUCTIONS.search(item.title):
            raise ValueError("unsafe_title")
        if item.assumption and (
            not TITLE.fullmatch(item.assumption) or INSTRUCTIONS.search(item.assumption)
        ):
            raise ValueError("unsafe_assumption")
        dates: dict[str, datetime | None] = {}
        assumptions = [item.assumption] if item.assumption else []
        flags = []
        for field in ("due", "start", "end"):
            date, assumption = resolve_date(getattr(item, field), now, zone)
            if date and (date > horizon or date < now and not item.past_date):
                raise ValueError("date_out_of_range")
            dates[field] = date
            if assumption:
                assumptions.append(assumption)
        if item.raw_date_phrase and item.relation != "cancel":
            try:
                phrase_date, phrase_assumption = resolve_date(item.raw_date_phrase, now, zone)
            except ValueError:
                phrase_date, phrase_assumption = None, None
            if phrase_date is not None and (
                phrase_date > horizon or phrase_date < now and not item.past_date
            ):
                phrase_date = None  # out of range: keep the reader's guess
            if phrase_date is not None and phrase_assumption is not None:
                if item.kind in ("deadline", "task", "reminder") and dates["due"] is not None:
                    dates["due"] = phrase_date
                    assumptions.append(phrase_assumption)
        if item.relation != "cancel" and item.kind == "deadline" and dates["due"] is None:
            raise ValueError("deadline_requires_due")
        start, end = dates["start"], dates["end"]
        if (
            item.relation != "cancel"
            and item.kind == "event"
            and (not start or not end or end <= start)
        ):
            raise ValueError("invalid_event_interval")
        if end and (not start or end <= start):
            raise ValueError("invalid_interval")
        if (
            item.relation != "cancel"
            and item.kind in ("task", "reminder")
            and not dates["due"]
            and not start
        ):
            raise ValueError("missing_date")
        priority = min(4, max(1, item.priority))
        effort = min(480, max(15, item.duration_estimate))
        if priority != item.priority or effort != item.duration_estimate:
            flags.append("priority_or_effort_clamped")
        if assumptions:
            flags.append("date_assumption")
        if item.past_date:
            flags.append("past_date_flagged")
        result.append(
            ValidatedCommitment(
                kind=item.kind,
                title=item.title,
                due=dates["due"],
                start=start,
                end=end,
                duration_estimate=effort,
                priority=priority,
                confidence=min(item.confidence, 0.6)
                if assumptions or item.past_date
                else item.confidence,
                assumption=" ".join(dict.fromkeys(assumptions)) or None,
                relation=item.relation,
                source_message_ids=(message_id,),
                flags=tuple(flags),
            )
        )
    return result

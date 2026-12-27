"""CSV export for audit trail events.

Generates a structured CSV with all event fields, suitable for
data analysis and compliance reporting.
"""
from __future__ import annotations

import csv
import io
import unicodedata

from django_events.models import EventAction


_ACTION_LABELS: dict[int, str] = {val: label for val, label in EventAction.choices}

_SIGNATURE_LABELS: dict[int, str] = {
    1: "Deletion Approved",
    2: "Authored",
    3: "Reviewed",
    4: "Change Approved",
}

# Column definitions: (header, accessor)
_COLUMNS = [
    ("Event ID", lambda ev, **_: ev.id),
    ("Timestamp", lambda ev, **_: ev.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if ev.timestamp else ""),
    ("Event Type", lambda ev, **_: ev.event_type or ""),
    ("Action", lambda ev, **_: _ACTION_LABELS.get(ev.action, str(ev.action))),
    ("Category", lambda ev, **kw: kw["category_map"].get(ev.category_id, "")),
    ("User ID", lambda ev, **_: ev.user_id or ""),
    ("User Login", lambda ev, **_: ev.user_login or ""),
    ("User Full Name", lambda ev, **_: ev.user_name or ""),
    ("Acting User Login", lambda ev, **_: ev.impersonator_login or ""),
    ("Acting User Name", lambda ev, **_: ev.impersonator_name or ""),
    ("Project", lambda ev, **kw: kw["project_map"].get(ev.project_id, "") if ev.project_id else ""),
    ("Database", lambda ev, **_: ev.db_name or ""),
    ("Table", lambda ev, **_: ev.table_name or ""),
    ("Object ID", lambda ev, **_: ev.object_id or ""),
    ("Description", lambda ev, **_: ev.description or ""),
    ("Reason", lambda ev, **_: ev.reason_custom_text or ""),
    ("State Before", lambda ev, **_: ev.state_before_change or ""),
    ("State After", lambda ev, **_: ev.state_after_change or ""),
    ("Signature Meaning", lambda ev, **_: _SIGNATURE_LABELS.get(ev.signature_meaning, "") if ev.signature_meaning else ""),
    ("Remote IP", lambda ev, **_: ev.remote_ip or ""),
    ("Request Path", lambda ev, **_: ev.request_path or ""),
]


_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _is_ignorable(char: str) -> bool:
    """Whitespace, control and invisible characters a spreadsheet may skip."""
    return char.isspace() or unicodedata.category(char) in ("Cc", "Cf")


def _sanitize_csv_cell(value) -> str:
    """Neutralize spreadsheet formula injection (CSV/DDE injection)."""
    text = "" if value is None else str(value)
    start = next((i for i, char in enumerate(text) if not _is_ignorable(char)), len(text))
    if text[:1] in ("\t", "\r", "\n"):
        return "'" + text
    # NFKC turns full-width signs, which some spreadsheets accept, into plain ones.
    stripped = unicodedata.normalize("NFKC", text[start:start + 1]) + text[start + 1:]
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        # Allow plain negative numbers (e.g. -42, -3.14) without quoting.
        if stripped[0] == "-":
            try:
                float(stripped)
                return text
            except ValueError:
                pass
        return "'" + text
    return text


def render_events_csv(events, *, category_map: dict, project_map: dict, total: int | None = None) -> str:
    """Render a list of Event model instances to CSV text.

    Args:
        events: iterable of Event (unified view) instances.
        category_map: {category_id: category_name} lookup.
        project_map: {project_id: project_name} lookup.
        total: how many events match; a last row says so when some are missing.

    Returns:
        CSV file content as a string.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow([col[0] for col in _COLUMNS])

    rows = 0
    for ev in events:
        rows += 1
        writer.writerow([
            _sanitize_csv_cell(col[1](ev, category_map=category_map, project_map=project_map))
            for col in _COLUMNS
        ])

    if total is not None and total > rows:
        writer.writerow([f"INCOMPLETE: the newest {rows} of {total} events. Narrow the filters."])

    return buf.getvalue()

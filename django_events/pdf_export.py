"""PDF export for audit trail events using xhtml2pdf.

Generates a landscape A4 PDF with event tables: header, filter metadata,
then one table per event.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from html import escape

from xhtml2pdf import pisa

from django_events.models import EventAction


_ACTION_LABELS: dict[int, str] = {val: label for val, label in EventAction.choices}

_SIGNATURE_LABELS: dict[int, str] = {
    1: "Deletion Approved",
    2: "Authored",
    3: "Reviewed",
    4: "Change Approved",
}


def render_events_pdf(events, *, filters: dict, category_map: dict, project_map: dict, total: int | None = None) -> bytes:
    """Render a list of Event model instances to a PDF document.

    Args:
        events: iterable of Event (unified view) instances.
        filters: dict of active filter labels for the metadata section.
        category_map: {category_id: category_name} lookup.
        project_map: {project_id: project_name} lookup.
        total: how many events match; the header says so when some are missing.

    Returns:
        PDF file content as bytes.
    """
    now = datetime.now(timezone.utc)
    now_str = now.strftime("%Y-%m-%d %H:%M:%S UTC")

    filter_rows = ""
    for key, value in filters.items():
        filter_rows += f"<tr><td class='label'>{escape(key)}</td><td>{escape(str(value))}</td></tr>"

    event_blocks = []
    for ev in events:
        ts = ev.timestamp
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S UTC") if ts else "—"
        action_label = _ACTION_LABELS.get(ev.action, str(ev.action))
        cat_name = category_map.get(ev.category_id, "")
        project_name = project_map.get(ev.project_id, "") if ev.project_id else ""

        acting = ""
        if ev.impersonator_login or ev.impersonator_name:
            acting = f"<br/>Acting user: {escape(ev.impersonator_name or '')} ({escape(ev.impersonator_login or '')})"

        state_change = ""
        if ev.event_type in ("audit", "access"):
            if ev.state_before_change != ev.state_after_change:
                if ev.state_before_change and ev.state_after_change:
                    state_change = f"{ev.state_before_change} → {ev.state_after_change}"
                elif ev.state_before_change:
                    state_change = f"Unset state: {ev.state_before_change}"
                elif ev.state_after_change:
                    state_change = f"Set state: {ev.state_after_change}"

        if ev.event_type in ("audit", "access"):
            block = f"""
            <table class="event">
              <tr>
                <td><span class="field-label">Timestamp</span><br/>{escape(ts_str)}</td>
                <td><span class="field-label">Event Type</span><br/>{escape(ev.event_type)}</td>
                <td><span class="field-label">Action</span><br/>{escape(action_label)}</td>
                <td><span class="field-label">Category</span><br/>{escape(cat_name)}</td>
                <td><span class="field-label">Remote IP</span><br/>{escape(ev.remote_ip or "")}</td>
                <td><span class="field-label">ID</span><br/><b>{escape(str(ev.id))}</b></td>
              </tr>
              <tr>
                <td><span class="field-label">User</span><br/>({escape(str(ev.user_id)) if ev.user_id else "N/A"}) {escape(ev.user_login or "SYSTEM")}</td>
                <td><span class="field-label">Full Name</span><br/>{escape(ev.user_name or "SYSTEM")}{acting}</td>
                <td><span class="field-label">Project</span><br/>{escape(project_name)}</td>
                <td><span class="field-label">Table</span><br/>{escape(ev.table_name or "")}</td>
                <td><span class="field-label">Object ID</span><br/>{escape(ev.object_id or "")}</td>
                <td><span class="field-label">State change</span><br/>{escape(state_change)}</td>
              </tr>
              <tr>
                <td colspan="3"><span class="field-label">Description</span><br/>{escape(ev.description or "")}</td>
                <td colspan="3"><span class="field-label">Reason</span><br/>{escape(ev.reason_custom_text or "")}</td>
              </tr>"""
        else:
            # auth event
            block = f"""
            <table class="event">
              <tr>
                <td><span class="field-label">Timestamp</span><br/>{escape(ts_str)}</td>
                <td><span class="field-label">Event Type</span><br/>{escape(ev.event_type)}</td>
                <td><span class="field-label">Action</span><br/>{escape(action_label)}</td>
                <td><span class="field-label">Category</span><br/>{escape(cat_name)}</td>
                <td><span class="field-label">Remote IP</span><br/>{escape(ev.remote_ip or "")}</td>
                <td><span class="field-label">ID</span><br/><b>{escape(str(ev.id))}</b></td>
              </tr>
              <tr>
                <td><span class="field-label">User</span><br/>({escape(str(ev.user_id)) if ev.user_id else "N/A"}) {escape(ev.user_login or "SYSTEM")}</td>
                <td><span class="field-label">Full Name</span><br/>{escape(ev.user_name or "SYSTEM")}{acting}</td>
                <td colspan="2"><span class="field-label">Description</span><br/>{escape(ev.description or "")}</td>
                <td colspan="2"><span class="field-label">Reason</span><br/>{escape(ev.reason_custom_text or "")}</td>
              </tr>"""

        if ev.signature_meaning:
            sig_label = _SIGNATURE_LABELS.get(ev.signature_meaning, str(ev.signature_meaning))
            block += f"""
              <tr>
                <td colspan="6"><span class="field-label">Electronic Signature</span><br/>
                  Name: <b>{escape(ev.user_name or "")}</b>;
                  Time: <b>{escape(ts_str)}</b>;
                  Meaning: <b>{escape(sig_label)}</b>
                </td>
              </tr>"""

        block += "\n            </table>"
        event_blocks.append(block)

    events_html = "\n".join(event_blocks)
    events_label = str(len(event_blocks))
    if total is not None and total > len(event_blocks):
        events_label = f"INCOMPLETE: the newest {len(event_blocks)} of {total}. Narrow the filters."

    html = f"""<!DOCTYPE html>
<html>
<head>
<style>
    @page {{
        size: A4 landscape;
        margin: 1.5cm 1.5cm 2.5cm 1.5cm;

        @frame footer {{
            -pdf-frame-content: footer-content;
            bottom: 0cm;
            margin-left: 1.5cm;
            margin-right: 1.5cm;
            height: 1.5cm;
        }}
    }}
    body {{
        font-family: Helvetica, Arial, sans-serif;
        font-size: 7pt;
        color: #222;
    }}
    .header-line {{
        border-bottom: 0.3pt solid #888;
        padding-bottom: 4pt;
        margin-bottom: 10pt;
        font-size: 7pt;
        color: #666;
    }}
    h1 {{
        text-align: center;
        font-size: 12pt;
        margin: 8pt 0 4pt 0;
    }}
    h2 {{
        text-align: center;
        font-size: 9pt;
        font-weight: normal;
        margin: 0 0 10pt 0;
    }}
    .meta-table {{
        margin-bottom: 10pt;
    }}
    .meta-table td {{
        font-size: 7pt;
        padding: 1pt 4pt;
        border: none;
    }}
    .meta-table td.label {{
        font-style: italic;
        width: 100pt;
    }}
    .meta-table td:nth-child(2) {{
        font-weight: bold;
    }}
    table.event {{
        width: 100%;
        border-collapse: collapse;
        margin-top: 8pt;
    }}
    table.event td {{
        border: 0.3pt solid #999;
        padding: 2pt 3pt;
        font-size: 6pt;
        vertical-align: top;
    }}
    .field-label {{
        font-size: 5pt;
        font-style: italic;
        color: #666;
    }}
    .footer {{
        font-size: 7pt;
        color: #666;
        width: 100%;
    }}
    .footer td {{
        border: none;
        padding: 0;
    }}
</style>
</head>
<body>
    <div class="header-line">
        Audit Trail &nbsp;&nbsp;|&nbsp;&nbsp; Confidential
    </div>

    <h1>AUDIT TRAIL</h1>

    <table class="meta-table">
        <tr><td class="label">Exported at</td><td>{escape(now_str)}</td></tr>
        {filter_rows}
        <tr><td class="label">Events</td><td>{events_label}</td></tr>
    </table>

    {events_html}

    <div id="footer-content">
        <table class="footer">
            <tr>
                <td>Exported: {escape(now_str)}</td>
                <td style="text-align: center">
                    Page <pdf:pagenumber/> / <pdf:pagecount/>
                </td>
                <td style="text-align: right; font-style: italic">Confidential</td>
            </tr>
        </table>
    </div>
</body>
</html>"""

    buf = io.BytesIO()
    # Reject any external/local URI fetches from xhtml2pdf (SSRF / LFI guard).
    pisa.CreatePDF(io.StringIO(html), dest=buf, link_callback=lambda uri, rel: "")
    return buf.getvalue()

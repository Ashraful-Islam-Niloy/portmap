"""Self-contained HTML host/port map, and a Markdown summary, plus a diff view."""
from __future__ import annotations

import html

from .diff import ScanDiff
from .models import CATEGORY_COLOUR, Scan

STATUS_COLOUR = {"new-host": "#3fb950", "gone-host": "#8b949e", "changed": "#e3b341", "unchanged": "#8b949e"}
STATUS_LABEL = {"new-host": "New host", "gone-host": "Host gone", "changed": "Changed", "unchanged": "Unchanged"}


def to_markdown(scan: Scan, generated: str) -> str:
    lines = [f"# Port map: {scan.label}", "", f"- **Generated:** {generated}", f"- **Hosts:** {len(scan.hosts)}", ""]
    for w in scan.warnings:
        lines.append(f"> ⚠️ {w}")
    if scan.warnings:
        lines.append("")
    for h in scan.hosts:
        lines.append(f"## {h.label}")
        if not h.ports:
            lines += ["No open ports recorded.", ""]
            continue
        lines += ["| Port | Service | Category | Version |", "|---|---|---|---|"]
        for p in h.ports:
            lines.append(f"| {p.key} | {p.service or '-'} | {p.category} | {p.version or '-'} |")
        lines.append("")
    return "\n".join(lines)


def to_html(scan: Scan, generated: str) -> str:
    esc = html.escape
    legend = "".join(f'<span class="tag" style="--c:{c}">{esc(cat)}</span>' for cat, c in CATEGORY_COLOUR.items() if cat != "other")
    hosts_html = []
    for h in scan.hosts:
        chips = "".join(
            f'<span class="port" style="--c:{CATEGORY_COLOUR.get(p.category, "#8b949e")}" title="{esc(p.version or p.service or "")}">{p.number}/{esc(p.proto)} {esc(p.service)}</span>'
            for p in h.ports
        ) or '<span class="meta">no open ports recorded</span>'
        hosts_html.append(f'<div class="host"><h3>{esc(h.label)}</h3><div class="ports">{chips}</div></div>')
    warn = "".join(f'<div class="warn">⚠️ {esc(w)}</div>' for w in scan.warnings)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PortMap: {esc(scan.label)}</title><style>
:root{{--bg:#0d1117;--card:#161b22;--line:#30363d;--ink:#e6edf3;--dim:#8b949e}}
@media (prefers-color-scheme:light){{:root{{--bg:#f6f8fa;--card:#fff;--line:#d0d7de;--ink:#1f2328;--dim:#59636e}}}}
*{{box-sizing:border-box}}body{{margin:0;padding:32px 16px;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}}
main{{max-width:1000px;margin:auto}}h1{{margin:0 0 4px}}.sub{{color:var(--dim);margin:0 0 16px}}
.legend{{margin-bottom:20px}}.tag{{display:inline-block;margin:0 6px 6px 0;padding:2px 10px;border-radius:99px;font-size:12px;background:var(--c);color:#0d1117;font-weight:600}}
.host{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;margin:12px 0}}
h3{{margin:0 0 10px;font-size:16px;word-break:break-all}}.ports{{display:flex;flex-wrap:wrap;gap:8px}}
.port{{padding:4px 10px;border-radius:8px;border:1px solid var(--c);color:var(--ink);font-size:13px;font-family:ui-monospace,monospace}}
.meta{{color:var(--dim);font-size:13px}}.warn{{background:#bc8cff22;border:1px solid #bc8cff;border-radius:8px;padding:8px 12px;margin-bottom:10px}}
</style></head><body><main><h1>Port map: {esc(scan.label)}</h1><p class="sub">Generated {esc(generated)} · {len(scan.hosts)} host(s)</p>
<div class="legend">{legend}</div>{warn}{''.join(hosts_html) or '<p>No hosts recorded.</p>'}
</main></body></html>"""


def diff_to_html(d: ScanDiff, generated: str) -> str:
    esc = html.escape
    counts = d.summary()
    chips = "".join(f'<div class="chip" style="--c:{STATUS_COLOUR[s]}"><b>{counts[s]}</b><span>{esc(STATUS_LABEL[s])}</span></div>' for s in STATUS_COLOUR)
    rows = []
    for h in d.hosts:
        if h.status == "unchanged":
            continue
        bits = []
        if h.new_ports:
            bits.append('<span class="meta">new:</span> ' + ", ".join(f'<span class="port new">{esc(p)}</span>' for p in h.new_ports))
        if h.closed_ports:
            bits.append('<span class="meta">closed:</span> ' + ", ".join(f'<span class="port closed">{esc(p)}</span>' for p in h.closed_ports))
        rows.append(
            f'<div class="host"><h3>{esc(h.address)} <span class="tag" style="--c:{STATUS_COLOUR[h.status]}">{esc(STATUS_LABEL[h.status])}</span></h3>'
            f'<div class="ports">{" &nbsp; ".join(bits) or "-"}</div></div>'
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PortMap diff</title><style>
:root{{--bg:#0d1117;--card:#161b22;--line:#30363d;--ink:#e6edf3;--dim:#8b949e}}
@media (prefers-color-scheme:light){{:root{{--bg:#f6f8fa;--card:#fff;--line:#d0d7de;--ink:#1f2328;--dim:#59636e}}}}
*{{box-sizing:border-box}}body{{margin:0;padding:32px 16px;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}}
main{{max-width:1000px;margin:auto}}h1{{margin:0 0 4px}}.sub{{color:var(--dim);margin:0 0 16px;word-break:break-word}}
.chips{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:20px}}
.chip{{background:var(--card);border:1px solid var(--line);border-top:3px solid var(--c);border-radius:10px;padding:12px}}
.chip b{{font-size:24px;display:block}}.chip span{{color:var(--dim);font-size:13px}}
.host{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;margin:10px 0}}
h3{{margin:0 0 8px;font-size:15px;word-break:break-all}}.tag{{padding:1px 9px;border-radius:99px;font-size:11px;border:1px solid var(--c);color:var(--c);margin-left:6px}}
.meta{{color:var(--dim)}}.port{{font-family:ui-monospace,monospace;padding:1px 6px;border-radius:5px}}.port.new{{color:#3fb950}}.port.closed{{color:#f85149}}
</style></head><body><main><h1>PortMap diff</h1><p class="sub">Generated {esc(generated)} · {esc(d.before.label)} &rarr; {esc(d.after.label)}</p>
<div class="chips">{chips}</div>{''.join(rows) or '<p>No changes.</p>'}
</main></body></html>"""

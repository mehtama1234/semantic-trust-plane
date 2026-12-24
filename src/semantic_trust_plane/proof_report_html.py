"""Render the workspace zero-drift proof report as one self-contained HTML page.

The page follows the house style (warm paper, ink, one rust mark, no green, light and dark from the reader's
setting). It loads nothing from the network, so it can be written anywhere by ``cli audit-workspace --html-out``.
Colour values mirror ``docs/house-kit/tokens.css``; keep the two in step.
"""

from __future__ import annotations

import html
from collections import Counter
from typing import Iterable, Mapping, Sequence

_CSS = """
:root{--paper:#f4ede1;--card:#fbf8f2;--sand:#ece3d3;--espresso:#2a1f19;--ink:#211a16;--mute:#54493f;--quiet:#6b5f54;
--line:#dccfba;--line-strong:#b9a98f;--rust:#9b4019;--on-dark:#f4ede1;--hatch:#7d7268;color-scheme:light;
--serif:"Source Serif 4","Iowan Old Style",Charter,Georgia,serif;--ui:Inter,"IBM Plex Sans","Helvetica Neue",Arial,sans-serif;
--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--paper:#0f0b09;--card:#1a1411;--sand:#221a16;--espresso:#060403;--ink:#f1e6d6;
--mute:#cdbfad;--quiet:#ab9d8b;--line:#3b3029;--line-strong:#5a4a3e;--rust:#c8622f;--on-dark:#f1e6d6;--hatch:#9a8d7e;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:400 1.0625rem/1.6 var(--serif);-webkit-font-smoothing:antialiased;overflow-wrap:anywhere}
.bar{background:var(--espresso);color:var(--on-dark);min-height:56px;display:flex;align-items:center;gap:16px;padding:0 16px;font:500 1rem var(--ui)}
.bar b{font:italic 500 1.25rem var(--serif)}
.bar span{font:500 .875rem var(--mono);letter-spacing:.16em;text-transform:uppercase;opacity:.82}
main{max-width:1120px;margin:0 auto;padding:32px 16px 64px}
.kicker{font:500 .875rem var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute);margin:0 0 8px}
h1{font:400 clamp(2rem,1.4rem + 2.4vw,3rem)/1.12 var(--serif);margin:0 0 12px;letter-spacing:-.01em}
h1 em{font-style:italic}
.lede{font-size:1.25rem;line-height:1.5;color:var(--mute);max-width:52ch;margin:0 0 24px}
.counts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));margin:0 0 32px;border:1px solid var(--line);background:var(--card)}
.counts div{padding:16px 24px;border-right:1px solid var(--line)}
.counts div:last-child{border-right:0}
.counts dt{font:500 .875rem var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute)}
.counts dd{margin:4px 0 0;font:400 clamp(2.25rem,1.8rem + 1.6vw,3.25rem)/1.1 var(--serif)}
.counts dd small{display:block;font:400 1rem var(--ui);color:var(--quiet);margin-top:4px}
figure{margin:0 0 40px;background:var(--card);border:1px solid var(--line);padding:24px}
.chart{margin:0;max-width:720px;display:grid;gap:12px}
.chart div{display:grid;grid-template-columns:minmax(6.5rem,9rem) 1fr;gap:16px;align-items:center}
.chart dt{font:500 .9375rem var(--mono);text-align:right}
.chart dd{margin:0;display:flex;align-items:center;gap:10px;border-left:1.25px solid var(--line-strong);padding-left:0}
.chart svg{display:block;flex:1;height:18px}
.chart .bar-ink{fill:var(--ink)}
.chart b{font:500 1rem var(--mono);min-width:2ch}
figcaption{display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-top:16px;font:400 1rem var(--ui);color:var(--mute)}
.plate{font:500 .875rem var(--mono);letter-spacing:.16em;border:1.25px solid var(--ink);color:var(--ink);padding:2px 10px}
.pill{font:500 .875rem var(--ui);border:1px dashed var(--line-strong);border-radius:999px;padding:2px 12px;color:var(--ink)}
h2{font:400 clamp(1.5rem,1.2rem + 1vw,2rem)/1.2 var(--serif);margin:0 0 16px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font:400 .9375rem/1.45 var(--ui)}
th,td{padding:12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font:500 .875rem var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--mute);background:var(--sand)}
code{font:400 .875rem var(--mono);color:var(--ink)}
.ok{font-weight:600;white-space:nowrap}
.ok::before{content:"\\2713\\00a0"}
.blocked{font-weight:600;white-space:nowrap;border:1.25px dashed var(--ink);padding:0 6px}
@media (max-width:760px){
 .counts div{border-right:0;border-bottom:1px solid var(--line)}
 .counts div:last-child{border-bottom:0}
 table,thead,tbody,tr,td{display:block}
 thead{position:absolute;left:-9999px}
 tr{border-bottom:1px solid var(--line-strong);padding:8px 0}
 td{border:0;padding:4px 16px;display:grid;grid-template-columns:8.5rem 1fr;gap:8px}
 td::before{content:attr(data-k);font:500 .875rem var(--mono);color:var(--mute);text-transform:uppercase;letter-spacing:.06em}
}
@media print{.bar{background:none;color:var(--ink)}}
"""

_HEADERS = ("Repository", "Pack Mode", "OKF Concept", "Epistemic", "Apache Ossie Model", "SHA-256", "Status")


def _epistemic_chart(rows: Sequence[Mapping[str, object]]) -> str:
    """A hand-drawn bar chart of concepts by epistemic class, drawn to scale from the table rows.

    Words and numbers are HTML (so they stay 14px on a phone); each bar is a small SVG drawn in ink.
    """
    counts = Counter(str(r["epistemic"]) for r in rows)
    if not counts:
        return ""
    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    top = max(v for _, v in items)
    out = [
        '<dl class="chart" role="img" aria-label="Concepts by epistemic class: '
        + html.escape(", ".join(f"{k} {v}" for k, v in items))
        + '" data-hk-signature>'
    ]
    for name, val in items:
        w = max(.5, 100 * val / top)
        out.append(
            f"<div><dt>{html.escape(name)}</dt><dd>"
            f'<svg viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true" focusable="false">'
            f'<rect class="bar-ink" x="0" y="0" width="{w:.2f}" height="10"/></svg>'
            f"<b>{val}</b></dd></div>"
        )
    out.append("</dl>")
    return "".join(out)


def render_workspace_proof_report(
    mesh_version: str,
    repo_count: int,
    total_verified: int,
    total_concepts: int,
    rows: Iterable[Mapping[str, object]],
) -> str:
    """Return the full HTML page.

    Each row holds ``repo``, ``pack``, ``concept``, ``epistemic``, ``model``, ``sha`` (short) and ``verified`` (bool).
    """
    rows = list(rows)
    v = html.escape(str(mesh_version))
    body_rows = []
    for r in rows:
        status = (
            '<span class="ok">VERIFIED</span>' if r["verified"] else '<span class="blocked">DRIFT_BLOCKED</span>'
        )
        cells = (
            f"<strong>{html.escape(str(r['repo']))}</strong>",
            f"<code>{html.escape(str(r['pack']))}</code>",
            f"<code>{html.escape(str(r['concept']))}</code>",
            f"<code>{html.escape(str(r['epistemic']))}</code>",
            f"<code>{html.escape(str(r['model']))}</code>",
            f"<code>{html.escape(str(r['sha']))}…</code>",
            status,
        )
        body_rows.append(
            "<tr>" + "".join(f'<td data-k="{k}">{c}</td>' for k, c in zip(_HEADERS, cells)) + "</tr>"
        )
    classes = len({str(r["epistemic"]) for r in rows})
    chart = _epistemic_chart(rows)
    figure = (
        f"<figure>{chart}<figcaption><span class=\"plate\">FIG. 1</span>"
        f"Concepts in this report, by epistemic class ({classes} classes)"
        "<span class=\"pill\" data-hk-label>Our reading</span></figcaption></figure>"
        if chart
        else ""
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>Workspace OKF ↔ Apache Ossie Proof Report (v{v})</title>"
        f"<style>{_CSS}</style></head><body>"
        "<header class='bar'><b>Semantic Trust Plane</b><span>Proof report</span></header>"
        "<main>"
        f"<p class='kicker'>Workspace audit · v{v}</p>"
        f"<h1>Workspace Zero-Drift Proof Report <em>(v{v})</em></h1>"
        "<p class='lede'>Each row pairs a written OKF rule with its Apache Ossie model and the SHA-256 seal that binds them.</p>"
        "<dl class='counts'>"
        f"<div><dt>Repositories</dt><dd>{int(repo_count)}<small>Repositories Audited</small></dd></div>"
        f"<div><dt>Attestations</dt><dd>{int(total_verified)}/{int(total_concepts)}"
        "<small>OKF ↔ Apache Ossie SHA-256 Attestations Verified</small></dd></div>"
        "</dl>"
        f"{figure}"
        "<h2>Every concept</h2>"
        "<table><thead><tr>" + "".join(f"<th>{h}</th>" for h in _HEADERS) + "</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody></table></main></body></html>"
    )

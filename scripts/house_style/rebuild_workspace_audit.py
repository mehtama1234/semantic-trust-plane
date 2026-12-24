"""Re-render docs/workspace-audit.html with the current generator, from the rows already in that file.

The live command (`cli audit-workspace --html-out docs/workspace-audit.html`) needs every sibling repository on
disk. This script keeps the published numbers exactly as they are and only applies the generator's new layout.
    PYTHONPATH=src python scripts/house_style/rebuild_workspace_audit.py
"""
import html
import re
from pathlib import Path

from semantic_trust_plane.proof_report_html import render_workspace_proof_report

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "workspace-audit.html"


def _text(cell: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", cell)).strip()


def main() -> None:
    src = PAGE.read_text(encoding="utf-8")
    flat = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", src[: src.index("<tbody>")]))
    version = re.search(r"Proof Report \(v([^)]+)\)", src).group(1)
    repos = int(re.search(r"(\d+) (?:Repositories Audited|\S+ Repositories Audited)", flat).group(1))
    ok, total = map(int, re.search(r"(\d+)/(\d+) ", flat).group(1, 2))
    body = src[src.index("<tbody>"):]
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", body):
        c = [_text(x) for x in re.findall(r"<td[^>]*>(.*?)</td>", tr)]
        rows.append({"repo": c[0], "pack": c[1], "concept": c[2], "epistemic": c[3], "model": c[4],
                     "sha": c[5].rstrip("…"), "verified": c[6] == "VERIFIED"})
    assert len(rows) == total, (len(rows), total)
    PAGE.write_text(render_workspace_proof_report(version, repos, ok, total, rows), encoding="utf-8")
    print(f"wrote {PAGE} ({len(rows)} rows)")


if __name__ == "__main__":
    main()

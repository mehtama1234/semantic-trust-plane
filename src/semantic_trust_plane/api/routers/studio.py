from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from ..deps import AppContainer, get_container
from ._legacy_studio_html import LEGACY_STUDIO_HTML

router = APIRouter(tags=["studio"])

_FALLBACK_STUDIO_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Semantic Trust Plane v8.0.0 — Governed Knowledge Studio</title>
  <style>
    :root {
      --page: #f3ede2;
      --paper: #fbf7f0;
      --sand: #ece4d5;
      --ink: #2b2622;
      --muted: #5a5047;
      --rust: #9a4a22;
      --line: rgba(43, 38, 34, 0.18);
      --line-strong: rgba(43, 38, 34, 0.45);
      --font-serif: Georgia, "Times New Roman", serif;
      --font-sans: system-ui, -apple-system, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--page);
      color: var(--ink);
      font-family: var(--font-serif);
      font-size: 16px;
      line-height: 1.55;
    }
    header {
      height: 50px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 24px;
      background: var(--paper);
      border-bottom: 1px solid var(--line-strong);
      font-family: var(--font-sans);
      font-size: 14px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 600;
      letter-spacing: 0.02em;
    }
    .brand-mark {
      width: 12px;
      height: 12px;
      background: var(--rust);
      display: inline-block;
    }
    main {
      max-width: 1100px;
      margin: 0 auto;
      padding: 28px 24px 64px;
    }
    .rule-double {
      border: 0;
      border-top: 1px solid var(--line-strong);
      border-bottom: 1px solid var(--line);
      height: 4px;
      margin: 20px 0;
    }
    .card {
      background: var(--paper);
      border: 1px solid var(--line-strong);
      padding: 20px;
      margin-bottom: 18px;
    }
    .btn-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 12px;
    }
    button {
      min-height: 44px;
      padding: 10px 16px;
      border: 1px solid var(--ink);
      background: var(--paper);
      color: var(--ink);
      font-family: var(--font-sans);
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    button.primary {
      background: var(--rust);
      border-color: var(--rust);
      color: #fbf7f0;
    }
    pre {
      background: var(--sand);
      border: 1px solid var(--line-strong);
      padding: 14px;
      font-family: var(--font-mono);
      font-size: 14px;
      overflow-x: auto;
      max-height: 360px;
    }
    .meta {
      font-family: var(--font-mono);
      font-size: 14px;
      color: var(--muted);
    }
    .badge-verified {
      display: inline-block;
      padding: 4px 10px;
      border: 1.5px solid var(--ink);
      font-family: var(--font-sans);
      font-size: 14px;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand"><span class="brand-mark"></span>Semantic Trust Plane v8.0.0</div>
    <div id="health-pill" class="badge-verified">Checking attestation status...</div>
  </header>
  <main>
    <h1 style="margin:0 0 8px;font-size:28px;">Governed Knowledge &amp; Semantic Control Plane</h1>
    <p class="meta" style="margin:0;">Every rulebook check, calculation, and receipt chain verified with cryptographic sealing. (Built SPA bundle not detected at <code>web/dist</code>; serving v8 studio fallback.)</p>
    <hr class="rule-double" />
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:18px;">Live Verification Workbench</h2>
      <div class="btn-row">
        <button type="button" class="primary" onclick="runQueryCase('net_rev')">Ask Verified Q3 Net Revenue</button>
        <button type="button" onclick="runQueryCase('rls_attack')">Test Cross-Tenant Block</button>
        <button type="button" onclick="runVerify()">Verify All Rules</button>
        <button type="button" onclick="loadReceipts()">Inspect Receipt Ledger</button>
        <button type="button" onclick="loadOpsStatus()">Check Readiness &amp; Plugins</button>
      </div>
    </div>
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:18px;">Response</h2>
      <pre id="out">Select an action above to inspect live Semantic Trust Plane v8.0.0 responses.</pre>
    </div>
  </main>
  <script>
    async function refreshHealth() {
      try {
        const h = await (await fetch('/health')).json();
        document.getElementById('health-pill').textContent =
          `${h.attestations_verified}/${h.concepts_loaded} Sealed · Ledger ${h.ledger_verified ? 'INTACT' : 'CONFLICT'}`;
      } catch (err) {
        document.getElementById('health-pill').textContent = 'Offline';
      }
    }
    async function runQueryCase(kind) {
      const payload = kind === 'net_rev'
        ? {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', group_by:['customer_segment'], filters:{fiscal_quarter:'Q3-2026'}}
        : {concept_id:'concept.net_revenue', user_id:'alice', role:'finance_analyst', org_id:'org-us', filters:{org_id:'org-eu'}};
      const res = await (await fetch('/v1/query', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)})).json();
      document.getElementById('out').textContent = JSON.stringify(res, null, 2);
      await refreshHealth();
    }
    async function runVerify() {
      const res = await (await fetch('/v1/verify')).json();
      document.getElementById('out').textContent = JSON.stringify(res, null, 2);
    }
    async function loadReceipts() {
      const res = await (await fetch('/v1/receipts')).json();
      document.getElementById('out').textContent = JSON.stringify(res, null, 2);
    }
    async function loadOpsStatus() {
      const res = await (await fetch('/v1/ops/status')).json();
      document.getElementById('out').textContent = JSON.stringify(res, null, 2);
    }
    refreshHealth();
  </script>
</body>
</html>"""


def _resolve_dist_dir(container: AppContainer) -> Path:
    if container.static_web_dir is not None:
        return container.static_web_dir
    return container.root / "web" / "dist"


def _safe_static_file(base_dir: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise HTTPException(status_code=404, detail="Static asset not found.")
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / rel_path).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Path traversal forbidden.") from exc
    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Static asset not found.")
    return candidate


def _serve_spa(container: AppContainer):
    dist_dir = _resolve_dist_dir(container)
    index_file = dist_dir / "index.html"
    if index_file.is_file():
        return FileResponse(index_file, media_type="text/html")
    return HTMLResponse(_FALLBACK_STUDIO_HTML)


@router.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return LEGACY_STUDIO_HTML


@router.get("/app", response_model=None)
def studio_app(container: AppContainer = Depends(get_container)):
    return _serve_spa(container)


@router.get("/assets/{asset_path:path}")
def serve_assets(
    asset_path: str,
    container: AppContainer = Depends(get_container),
) -> FileResponse:
    dist_dir = _resolve_dist_dir(container)
    file_path = _safe_static_file(dist_dir / "assets", asset_path)
    return FileResponse(file_path)


@router.get("/app/assets/{asset_path:path}")
def serve_app_assets(
    asset_path: str,
    container: AppContainer = Depends(get_container),
) -> FileResponse:
    dist_dir = _resolve_dist_dir(container)
    file_path = _safe_static_file(dist_dir / "assets", asset_path)
    return FileResponse(file_path)


@router.get("/fonts/{font_path:path}")
def serve_fonts(
    font_path: str,
    container: AppContainer = Depends(get_container),
) -> FileResponse:
    dist_dir = _resolve_dist_dir(container)
    file_path = _safe_static_file(dist_dir / "fonts", font_path)
    return FileResponse(file_path)


@router.get("/app/fonts/{font_path:path}")
def serve_app_fonts(
    font_path: str,
    container: AppContainer = Depends(get_container),
) -> FileResponse:
    dist_dir = _resolve_dist_dir(container)
    file_path = _safe_static_file(dist_dir / "fonts", font_path)
    return FileResponse(file_path)

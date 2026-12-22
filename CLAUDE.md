# CLAUDE.md

Read [AGENTS.md](./AGENTS.md) and [ARCHITECTURE.md](./ARCHITECTURE.md) before making changes.

## Quick Verification Loop
```bash
PYTHONPATH=src python -m semantic_trust_plane.cli verify
PYTHONPATH=src python -m pytest tests/test_v8_ops_sdk_concurrency.py -q
```

## Key Invariants
- Never bypass `ossie_compiler.py` with raw LLM-generated SQL.
- Never alter `ossie/*.yaml` without updating its `okf/*.md` SHA-256 via `cli attest`.
- Never serialize raw PII or raw audio into receipts or ledger entries.
- Keep `docs/openapi.json` and `docs/index.html` in sync with `src/` and `web/`.

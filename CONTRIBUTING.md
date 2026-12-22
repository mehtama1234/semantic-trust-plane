# Contributing to Semantic Trust Plane

Welcome! Semantic Trust Plane is Apache-2.0 open source and built for both human contributors and AI coding agents.

## 60-Second Local Setup

```bash
git clone https://github.com/mehtama1234/semantic-trust-plane.git
cd semantic-trust-plane
pip install -e ".[dev]"
PYTHONPATH=src python -m semantic_trust_plane.cli doctor --mode=prod
PYTHONPATH=src python -m pytest tests/test_v8_ops_sdk_concurrency.py -q
```

## Pull Request Checklist

1. **Zero Drift:** Run `python -m semantic_trust_plane.cli verify` — every OKF rule must match its Apache Ossie YAML SHA-256.
2. **Tests Pass:** Add deterministic tests for new behavior and confirm `pytest -q` passes with zero regressions.
3. **OpenAPI & SDK Parity:** If you add or change an HTTP endpoint, update `docs/openapi.json` and `sdk/typescript/`.
4. **Plain-Language Clarity:** Keep user-facing docs and UI copy free of unexplained jargon and vague buzzwords.
5. **Frontend Guards (if touching `web/`):** Zero green hex/rgb values, zero inline `style=` attributes, and zero `axe-core` accessibility violations.

See [AGENTS.md](./AGENTS.md) and [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete module map and design invariants.

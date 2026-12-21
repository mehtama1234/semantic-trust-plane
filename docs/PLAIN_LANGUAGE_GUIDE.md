# Semantic Trust Plane — Plain-Language Platform & Product Guide

**A shared rulebook and multi-checker audit ledger that keeps AI answers, live streams, and cross-company claims verifiable offline.**

---

## 1. The Problem It Solves

When an AI answers a business question—such as "What was net revenue last quarter?"—two things go wrong in practice:

1. **Definition drift:** The written business policy defines "net revenue" one way, while the database query calculates it another way, producing silent reporting errors.
2. **Single-server trust:** If one company's server writes its own audit log, an outside auditor, partner, or regulator has no way to prove the log was never edited later.

---

## 2. How the Platform Works From First Principles

```mermaid
flowchart LR
    P["Written Business Meaning<br/>(The 'Why')"] --> C["Exact Match Check"]
    Q["Executable Query or Rule<br/>(The 'How')"] --> C
    C -->|"Mismatch"| X["Stop Immediately<br/>(Fail Closed)"]
    C -->|"Verified Match"| S["Live Stream Guard<br/>Watches every word, tool,<br/>voice turn, or motor command"]
    S --> W["Three Independent Checkers<br/>Co-sign every checkpoint<br/>&amp; quarantine any tamper attempt"]
```

### Four Core Jobs
1. **Lock meaning to execution:** Every business definition is cryptographically tied to the exact query or rule that computes it. If either side drifts, execution stops.
2. **Watch live streams piece by piece:** As tokens, tool calls, voice turns, or physical commands stream out, the guard checks active permissions, budgets, and privacy rules in real time and halts immediately if a permission is revoked mid-flight.
3. **Require three independent checkers:** Multiple separate nodes co-sign every checkpoint. If any node tries to show two conflicting histories, rewrite past entries, or tamper with its local database, the other nodes automatically quarantine it.
4. **Share proof without leaking private data:** Organizations can exchange verified claims with partners without exposing the underlying raw customer records.

---

## 3. Verified Proof

- **Log-cheating defense:** `5 / 5` distinct tamper and fork attacks (split view, history rewrite, sequence rollback, tip fork, and direct database tampering) were automatically detected and quarantined.
- **Instant revocation:** Revoking a safety rule or access token propagates across peers and blocks further runs immediately.
- **Automated verification:** All core governance, federation, and second-language verifier tests pass with `0` failures.

---

## 4. Honest Limits

- Digital signatures prove *what* was checked and *that the record was not altered afterward*; they do not replace legal counsel or external financial auditors.

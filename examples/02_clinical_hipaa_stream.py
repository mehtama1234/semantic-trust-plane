"""5-Minute Starter 02: Clinical & Voice Live Split-Chunk PII Redaction via v8.0 API.

Run:
    PYTHONPATH=src python examples/02_clinical_hipaa_stream.py
"""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from semantic_trust_plane.server import create_app


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    client = TestClient(create_app(repo_root))
    started = client.post(
        "/v1/stream/open",
        json={
            "stream_type": "voice_turn",
            "principal": {"user_id": "nurse-1", "role": "clinician", "org": "org-eu-clinical"},
            "execution_boundary": "read_only",
        },
    )
    started.raise_for_status()
    stream_id = started.json()["stream_id"]

    chunks = [
        "Patient follow-up scheduled for Tuesday. ",
        "Contact email is jane.doe@",
        "hospital-example.org and SSN 123-45-6789.",
    ]
    for idx, text in enumerate(chunks):
        res = client.post(
            f"/v1/stream/{stream_id}/chunk",
            json={"seq": idx, "kind": "token", "content": text},
        )
        res.raise_for_status()
        body = res.json()
        print(f"Chunk {idx} [{body['action']}]: {body['sanitized_content']}")

    receipt = client.post(f"/v1/stream/{stream_id}/finalize").json()
    print(
        f"Signed receipt status={receipt['status']}, redactions={receipt['total_pii_redactions']}, "
        f"zero_raw_audio={receipt['zero_raw_audio']}"
    )


if __name__ == "__main__":
    main()

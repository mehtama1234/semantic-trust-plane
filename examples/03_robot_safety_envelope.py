"""5-Minute Starter 03: Physical-AI Robot Actuator Safety Envelope Clamp via v8.0 API.

Run:
    PYTHONPATH=src python examples/03_robot_safety_envelope.py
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
            "stream_type": "actuator_command",
            "principal": {"user_id": "cell-operator-1", "role": "robotics_operator", "org": "org-robotics-edge"},
            "execution_boundary": "physical_interlock_required",
        },
    )
    started.raise_for_status()
    stream_id = started.json()["stream_id"]

    safe = client.post(
        f"/v1/stream/{stream_id}/chunk",
        json={"seq": 0, "kind": "actuator_command", "content": {"joint": "arm_joint_3", "torque_nm": 22.0, "max_torque_nm": 50.0}},
    ).json()
    print(f"Safe command (22 Nm):     action={safe['action']}")

    overload = client.post(
        f"/v1/stream/{stream_id}/chunk",
        json={"seq": 1, "kind": "actuator_command", "content": {"joint": "arm_joint_3", "torque_nm": 84.0, "max_torque_nm": 50.0}},
    ).json()
    print(f"Overload command (84 Nm): action={overload['action']} | reason={overload.get('abort_reason')}")


if __name__ == "__main__":
    main()

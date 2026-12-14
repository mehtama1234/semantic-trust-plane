from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class StorageBackend(Protocol):
    """Unified persistence backend protocol with strict tenant_id isolation."""

    backend_name: str

    def apply_migrations(self) -> list[str]: ...
    def ping(self) -> tuple[bool, str]: ...
    def append_receipt(self, tenant_id: str, payload: dict[str, Any]) -> dict[str, Any]: ...
    def list_receipts(self, tenant_id: str) -> list[dict[str, Any]]: ...
    def put_record(
        self,
        collection: str,
        tenant_id: str,
        record_id: str,
        data: dict[str, Any],
    ) -> None: ...
    def get_record(
        self,
        collection: str,
        tenant_id: str,
        record_id: str,
    ) -> dict[str, Any] | None: ...
    def list_records(self, collection: str, tenant_id: str) -> list[dict[str, Any]]: ...
    def delete_record(self, collection: str, tenant_id: str, record_id: str) -> bool: ...
    def close(self) -> None: ...


__all__ = ["StorageBackend"]

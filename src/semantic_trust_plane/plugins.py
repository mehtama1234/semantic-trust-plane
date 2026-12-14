from __future__ import annotations

import importlib
import threading
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from typing import Any, Literal

PLUGIN_GROUPS: tuple[str, ...] = (
    "trustplane.storage",
    "trustplane.kms",
    "trustplane.adapters",
    "trustplane.compliance_packs",
)

PluginSource = Literal["builtin", "entry_point", "manual"]


@dataclass(frozen=True)
class PluginDescriptor:
    group: str
    name: str
    factory: Any
    source: PluginSource
    version: str = "8.0.0"

    def to_dict(self) -> dict[str, Any]:
        factory_name = getattr(self.factory, "__name__", None) or type(self.factory).__name__
        return {
            "group": self.group,
            "name": self.name,
            "source": self.source,
            "version": self.version,
            "factory": str(factory_name),
        }


class _LazyModuleAttr:
    """Defers importing optional/sibling module attributes until resolved."""

    def __init__(self, module_path: str, attr_name: str) -> None:
        self._module_path = module_path
        self._attr_name = attr_name
        self.__name__ = attr_name

    def resolve(self) -> Any:
        mod = importlib.import_module(self._module_path, package=__package__)
        return getattr(mod, self._attr_name)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        target = self.resolve()
        return target(*args, **kwargs)


@dataclass(frozen=True)
class BuiltinAdapterPlugin:
    """Adapter plugin wrapper binding import/export for a semantic format."""

    format_name: str

    def import_source(self, source: Any, out_root: Any = None, **kwargs: Any) -> Any:
        from .universal_adapters import import_adapter

        return import_adapter(self.format_name, source, out_root, **kwargs)

    def export_model(self, model: Any, concepts: Any = None) -> str:
        from .universal_adapters import export_adapter

        return export_adapter(self.format_name, model, concepts)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.import_source(*args, **kwargs)


@dataclass(frozen=True)
class BuiltinCompliancePack:
    """Built-in compliance framework pack descriptor."""

    framework_id: str
    title: str
    standard: str

    def evaluate(self, engine: Any, *, run_eval: bool = False) -> Any:
        return engine.evaluate_matrix(frameworks=[self.framework_id], run_eval=run_eval)

    def __call__(self, engine: Any, *, run_eval: bool = False) -> Any:
        return self.evaluate(engine, run_eval=run_eval)


class PluginRegistry:
    """Thread-safe plugin registry supporting builtins and Python entry_points."""

    def __init__(self, *, load_entry_points: bool = True) -> None:
        self._lock = threading.RLock()
        self._plugins: dict[tuple[str, str], PluginDescriptor] = {}
        self._register_builtins()
        if load_entry_points:
            self.discover_entry_points()

    @staticmethod
    def _validate_group(group: str) -> None:
        if group not in PLUGIN_GROUPS:
            raise ValueError(
                f"Unknown plugin group '{group}'. Expected one of {PLUGIN_GROUPS}."
            )

    def _register_builtins(self) -> None:
        # 1. Storage backends
        from .storage import PostgresStorageBackend, SQLiteStorageBackend

        self.register("trustplane.storage", "sqlite", SQLiteStorageBackend, source="builtin")
        self.register("trustplane.storage", "postgres", PostgresStorageBackend, source="builtin")

        # 2. KMS providers (lazy-safe in case optional deps or sibling modules aren't loaded yet)
        kms_bindings = (
            ("local", "LocalEncryptedKeyManager"),
            ("aws", "AWSKMSAdapter"),
            ("gcp", "GCPKMSAdapter"),
            ("vault", "VaultTransitAdapter"),
        )
        try:
            kms_mod = importlib.import_module(".kms", package=__package__)
        except Exception:
            kms_mod = None
        for name, attr in kms_bindings:
            factory = (
                getattr(kms_mod, attr)
                if kms_mod is not None and hasattr(kms_mod, attr)
                else _LazyModuleAttr(".kms", attr)
            )
            self.register("trustplane.kms", name, factory, source="builtin")

        # 3. Universal semantic adapters
        for fmt_name in ("dbt_metricflow", "lookml", "cube", "snowflake_sv"):
            self.register(
                "trustplane.adapters",
                fmt_name,
                BuiltinAdapterPlugin(format_name=fmt_name),
                source="builtin",
            )

        # 4. Compliance packs
        compliance_packs = (
            ("eu_ai_act", "EU AI Act (Regulation (EU) 2024/1689) High-Risk Art. 9-15", "2024/1689"),
            ("soc2_type2", "SOC 2 Type II (Trust Services Criteria CC6 / CC7 / CC8)", "TSC-2017/2022"),
            ("hipaa_safe_harbor", "HIPAA Safe Harbor (45 CFR §164.514(b)(2))", "45-CFR-164.514"),
            ("cfr_part_11", "21 CFR Part 11 Electronic Records & Electronic Signatures", "21-CFR-Part-11"),
            ("iso_42001", "ISO/IEC 42001 AI Management System (AIMS)", "42001:2023"),
        )
        for fw_id, title, std in compliance_packs:
            self.register(
                "trustplane.compliance_packs",
                fw_id,
                BuiltinCompliancePack(framework_id=fw_id, title=title, standard=std),
                source="builtin",
            )

    def register(
        self,
        group: str,
        name: str,
        factory: Any,
        *,
        source: PluginSource = "manual",
        version: str = "8.0.0",
    ) -> None:
        self._validate_group(group)
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Plugin name must be non-empty.")
        desc = PluginDescriptor(
            group=group,
            name=clean_name,
            factory=factory,
            source=source,
            version=version,
        )
        with self._lock:
            self._plugins[(group, clean_name)] = desc

    def unregister(self, group: str, name: str) -> bool:
        self._validate_group(group)
        with self._lock:
            return self._plugins.pop((group, name.strip()), None) is not None

    def get(self, group: str, name: str) -> Any:
        self._validate_group(group)
        clean_name = name.strip()
        with self._lock:
            desc = self._plugins.get((group, clean_name))
        if desc is None:
            raise KeyError(f"Plugin '{clean_name}' not registered in group '{group}'.")
        factory = desc.factory
        if isinstance(factory, _LazyModuleAttr):
            resolved = factory.resolve()
            with self._lock:
                self._plugins[(group, clean_name)] = PluginDescriptor(
                    group=desc.group,
                    name=desc.name,
                    factory=resolved,
                    source=desc.source,
                    version=desc.version,
                )
            return resolved
        return factory

    def list_plugins(self, group: str | None = None) -> list[PluginDescriptor]:
        if group is not None:
            self._validate_group(group)
        with self._lock:
            items = [
                desc
                for desc in self._plugins.values()
                if group is None or desc.group == group
            ]
        items.sort(key=lambda d: (d.group, d.name))
        return items

    def discover_entry_points(self) -> int:
        """Discover plugins via importlib.metadata.entry_points for each PLUGIN_GROUPS."""
        loaded = 0
        for group in PLUGIN_GROUPS:
            try:
                eps = importlib_metadata.entry_points(group=group)
            except TypeError:  # pragma: no cover - legacy importlib.metadata signature
                all_eps = importlib_metadata.entry_points()
                eps = all_eps.get(group, ()) if isinstance(all_eps, dict) else ()
            except Exception:
                continue

            for ep in eps:
                try:
                    factory = ep.load()
                except Exception:
                    continue
                dist = getattr(ep, "dist", None)
                ver = str(getattr(dist, "version", "8.0.0")) if dist is not None else "8.0.0"
                self.register(
                    group,
                    ep.name,
                    factory,
                    source="entry_point",
                    version=ver,
                )
                loaded += 1
        return loaded


__all__ = [
    "PLUGIN_GROUPS",
    "PluginDescriptor",
    "PluginRegistry",
    "BuiltinAdapterPlugin",
    "BuiltinCompliancePack",
]

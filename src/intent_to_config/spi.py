"""Plugin SPI + trusted allowlist registry (Plan v2 sections 1, 8).

Plugins are trusted installed packages only: no runtime upload, no dynamic
install, and an in-process plugin is NOT claimed to be sandboxed. A renderer
declares the reconciliation modes it can implement safely per domain;
unsupported modes are rejected, never silently downgraded.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .capability import CapabilityDeclaration
from .errors import UnsupportedFeatureError
from .intent import ReconciliationMode, TargetProfile

PLUGIN_SPI_VERSION = "1.0"


class SpiCompatibilityError(Exception):
    pass


def check_spi_compatibility(plugin_spi_version: str) -> None:
    """Same major version is compatible; anything else is rejected at load."""
    plugin_major = plugin_spi_version.split(".")[0]
    core_major = PLUGIN_SPI_VERSION.split(".")[0]
    if plugin_major != core_major:
        raise SpiCompatibilityError(
            f"plugin SPI {plugin_spi_version} incompatible with core "
            f"SPI {PLUGIN_SPI_VERSION}")


@runtime_checkable
class RendererPlugin(Protocol):
    """Contract every vendor renderer implements (stages 05-07 of pipeline)."""

    name: str
    version: str
    spi_version: str
    target: TargetProfile

    def capability_declaration(self) -> CapabilityDeclaration: ...

    def safe_modes(self, domain: str) -> list[ReconciliationMode]: ...

    # Stages 05-07 (M1): lower intent to typed IR, serialize IR to payload.
    # Typed as Any here to keep the SPI free of IR/artifact import cycles;
    # concrete signatures: build_ir(doc, operation, coverage) -> IrProgram,
    # serialize(program, operation) -> payload, verification(doc, operation),
    # commit_contract(), matches_target(target) -> bool.
    def build_ir(self, doc, operation, coverage): ...  # noqa: ANN001, ANN201

    def serialize(self, program, operation): ...  # noqa: ANN001, ANN201


class PluginRegistry:
    """Allowlist-only registry. Registration is explicit, in code, at startup."""

    def __init__(self, allowlist: set[str]) -> None:
        self._allowlist = set(allowlist)
        self._plugins: dict[str, RendererPlugin] = {}

    def register(self, plugin: RendererPlugin) -> None:
        if plugin.name not in self._allowlist:
            raise UnsupportedFeatureError(
                f"plugin:{plugin.name}", "not on the trusted allowlist")
        check_spi_compatibility(plugin.spi_version)
        if plugin.name in self._plugins:
            raise ValueError(f"plugin {plugin.name} already registered")
        self._plugins[plugin.name] = plugin

    def get(self, name: str) -> RendererPlugin:
        try:
            return self._plugins[name]
        except KeyError:
            raise UnsupportedFeatureError(f"plugin:{name}", "not registered") from None

    def names(self) -> list[str]:
        return sorted(self._plugins)

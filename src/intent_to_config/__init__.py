"""Intent-to-running-config compiler (M4: IOS-XE + EOS + Junos).

Library + stateless FastAPI service (``intent_to_config.api``, extra
``[api]``) over the same core. No device push, no credentials, no
orchestration. Output is golden-tested (support state: generated),
NOT device-verified (M5).
"""

__version__ = "0.5.0"

from .artifact import (
    ApplyPlan,
    ArtifactType,
    CommitContract,
    ConfigurationArtifact,
    Operation,
    Provenance,
    SafetyFinding,
)
from .canonical import canonical_serialize, intent_hash
from .capability import CapabilityDeclaration, SupportState
from .compiler import ValidationResult, export_intent_schema, validate_intent
from .diff import (
    BASELINE_HASH_ALGORITHM_VERSION,
    DiffResult,
    DiffStatus,
    NonDiffableEntry,
    RollbackPrimitive,
    RollbackPrimitiveKind,
    RollbackPrimitiveStatus,
    RollbackResult,
    base_config_hash,
    diff_intent,
    rollback_plan,
)
from .errors import IntentValidationError, UnsupportedFeatureError, ValidationIssue
from .intent import INTENT_SCHEMA_VERSION, IntentDocument, ReconciliationMode, TargetProfile
from .ir import CoverageTracker, IrProgram, Operation as IrOperation, OrderGroup
from .plugins.eos import EosPlugin
from .plugins.iosxe import IosXePlugin
from .plugins.junos import JunosPlugin
from .render import RenderResult, compile_intent, default_registry
from .schema_gate import SchemaChangeReport, classify_schema_change
from .spi import PLUGIN_SPI_VERSION, PluginRegistry, RendererPlugin

__all__ = [
    "BASELINE_HASH_ALGORITHM_VERSION",
    "INTENT_SCHEMA_VERSION",
    "PLUGIN_SPI_VERSION",
    "ApplyPlan",
    "ArtifactType",
    "CapabilityDeclaration",
    "CommitContract",
    "ConfigurationArtifact",
    "CoverageTracker",
    "EosPlugin",
    "IosXePlugin",
    "JunosPlugin",
    "IrOperation",
    "IrProgram",
    "OrderGroup",
    "RenderResult",
    "DiffResult",
    "DiffStatus",
    "NonDiffableEntry",
    "RollbackPrimitive",
    "RollbackPrimitiveKind",
    "RollbackPrimitiveStatus",
    "RollbackResult",
    "IntentDocument",
    "IntentValidationError",
    "Operation",
    "PluginRegistry",
    "Provenance",
    "ReconciliationMode",
    "RendererPlugin",
    "SafetyFinding",
    "SchemaChangeReport",
    "SupportState",
    "TargetProfile",
    "UnsupportedFeatureError",
    "ValidationIssue",
    "ValidationResult",
    "base_config_hash",
    "canonical_serialize",
    "diff_intent",
    "rollback_plan",
    "compile_intent",
    "default_registry",
    "classify_schema_change",
    "export_intent_schema",
    "intent_hash",
    "validate_intent",
]

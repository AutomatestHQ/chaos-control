"""ChaosControl v4.0.0 Core Multi-Device Registry, 3-Tier Nickname Router, and Self-Learning Engine."""

from .audit_log import CampaignAuditLog
from .campaign_runner import (
    CampaignRunner,
    evaluate_item_preconditions,
    execute_item_groups_with_deferral,
)
from .device_registry import (
    DESKTOP_PLATFORMS,
    MOBILE_PLATFORMS,
    NICKNAME_RE,
    REGISTRY_VERSION,
    VALID_SLOTS,
    DeviceRegistry,
    SlotOccupiedError,
    validate_nickname,
)
from .learning_engine import (
    LearningEngine,
    scrub_sensitive_telemetry,
)
from .nickname_router import (
    DEFAULT_HEARTBEAT_TTL_MS,
    AmbiguousDeviceTargetError,
    DeviceNotEnrolledError,
    DeviceOfflineError,
    DeviceRoutingError,
    resolve_target_device,
)
from .risk_gate import (
    RISK_TIERS,
    build_dry_run_preview,
    classify_step_risk,
    wrap_untrusted_screen_content,
)
from .version import APP_VERSION, APP_VERSION_CODE

__all__ = [
    "APP_VERSION",
    "APP_VERSION_CODE",
    "AmbiguousDeviceTargetError",
    "CampaignAuditLog",
    "CampaignRunner",
    "DEFAULT_HEARTBEAT_TTL_MS",
    "DESKTOP_PLATFORMS",
    "DeviceNotEnrolledError",
    "DeviceOfflineError",
    "DeviceRegistry",
    "DeviceRoutingError",
    "LearningEngine",
    "MOBILE_PLATFORMS",
    "NICKNAME_RE",
    "REGISTRY_VERSION",
    "RISK_TIERS",
    "SlotOccupiedError",
    "VALID_SLOTS",
    "build_dry_run_preview",
    "classify_step_risk",
    "resolve_target_device",
    "scrub_sensitive_telemetry",
    "validate_nickname",
    "wrap_untrusted_screen_content",
]

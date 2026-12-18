"""ChaosControl v3.0.1 Core Multi-Device Registry, 3-Tier Nickname Router, and Self-Learning Engine."""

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
from .version import APP_VERSION, APP_VERSION_CODE

__all__ = [
    "APP_VERSION",
    "APP_VERSION_CODE",
    "AmbiguousDeviceTargetError",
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
    "SlotOccupiedError",
    "VALID_SLOTS",
    "resolve_target_device",
    "scrub_sensitive_telemetry",
    "validate_nickname",
]

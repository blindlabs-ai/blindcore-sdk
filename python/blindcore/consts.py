"""Single Source of Truth (SSOT) constants for the BlindCore Python SDK."""

from __future__ import annotations

from pathlib import Path

# API Route Paths
ROUTE_HEALTH = "/health"
ROUTE_FRAME_EVAL = "/api/v1/frame/eval"
ROUTE_FRAME_INGEST = "/api/v1/frame/ingest"
ROUTE_AUDIO_ANALYZE = "/api/v1/media/audio/analyze"
ROUTE_IMAGE_ANALYZE = "/api/v1/media/image/analyze"
ROUTE_IMAGE_COMPARE = "/api/v1/media/image/compare"
ROUTE_VAULT_PARTITIONS = "/api/v1/vault/partitions"
ROUTE_VAULT_KEYS = "/api/v1/vault/keys"
ROUTE_VAULT_KEYS_ROTATE = "/api/v1/vault/keys/rotate"
ROUTE_VAULT_KEYS_REVOKE = "/api/v1/vault/keys/revoke"
ROUTE_VAULT_SECRETS = "/api/v1/vault/secrets"
ROUTE_VAULT_AUDIT = "/api/v1/vault/audit"
ROUTE_VEC_STATUS = "/api/v1/vec/status"
ROUTE_VEC_BUILD = "/api/v1/vec/build"
ROUTE_VEC_SEARCH = "/api/v1/vec/search"

# HTTP & Transport Defaults
HTTP_OK = 200
HTTP_SERVICE_UNAVAILABLE = 503
DEFAULT_TIMEOUT_S = 30.0
DEFAULT_HEALTH_TIMEOUT_S = 0.5
MAX_HEALTH_BODY_BYTES = 1024
HEADER_ACCEPT = "Accept"
HEADER_AUTHORIZATION = "Authorization"
HEADER_CONTENT_TYPE = "Content-Type"
MIME_JSON = "application/json"
BEARER_PREFIX = "Bearer "

# Duration & Frame / Table Defaults
UNIT_NS: dict[str, int] = {
    "ns": 1,
    "us": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60 * 1_000_000_000,
    "h": 3_600 * 1_000_000_000,
    "d": 86_400 * 1_000_000_000,
}
DURATION_SUFFIX_ORDER: tuple[str, ...] = ("ns", "us", "ms", "s", "m", "h", "d")
DEFAULT_TS_COL = "t_event_ns"
DEFAULT_OHLCV_BUCKET = "1m"
DEFAULT_PRICE_COL = "price"
DEFAULT_ASOF_PREFIX = "r_"
DEFAULT_HEAD_LIMIT = 5
US_PER_MS = 1000.0

# Media Defaults & PCM Scaling
DEFAULT_SAMPLE_RATE = 16_000
DEFAULT_AUDIO_CHANNELS = 1
DEFAULT_IMAGE_CHANNELS = 3
DEFAULT_AUDIO_TAG = "clip"
DEFAULT_IMAGE_TAG = "image"
PCM16_MAX = 32_767
PCM16_SCALE = 32_767.0
RAW_ARRAY_DTYPE = "uint8"
IMAGE_SHAPE_GRAY_NDIM = 2
IMAGE_SHAPE_RGB_NDIM = 3

# Vault & MicroVM Defaults
DEFAULT_ORG_ID = "default"
DEFAULT_ENV = "dev"
DEFAULT_FORK_ENV = "preview"
DEFAULT_VM_LABEL = "main"
DEFAULT_FORK_LABEL = "branch"
DEFAULT_KEY_SCOPE = "partition"
DEFAULT_KEY_LABEL = "agent-key"
DEFAULT_VM_MAX_MEM_MB = 256
DEFAULT_VM_MAX_DISK_MB = 1024
DEFAULT_VM_MAX_QPS = 500
DEFAULT_AUDIT_LIMIT = 50
VAULT_BUNDLE_FLAG = "1"

# Enterprise Profiles & CLI Defaults
GLOBAL_PROFILE_PATH = Path.home() / ".config" / "blindlabs" / "profiles.json"
PROJECT_PROFILE_FILE = ".blindlabs.json"
LOCAL_PROFILE_FILE = ".blindlabs.local.json"
DEFAULT_PROFILE_NAME = "default"
DEFAULT_SERVER_URL = "http://127.0.0.1:3001"
PRIVATE_FILE_MODE = 0o600
API_KEY_PREVIEW_LEN = 14
API_KEY_MASK_ELLIPSIS = "..."
API_KEY_MASK_SHORT = "***"
PROFILE_LAYER_FIELDS: tuple[str, ...] = ("url", "api_key", "org", "project", "partition_id")
PROFILE_ENV_MAP: tuple[tuple[str, str], ...] = (
    ("BLINDLABS_URL", "url"),
    ("BLINDLABS_API_KEY", "api_key"),
    ("BLINDLABS_ORG", "org"),
    ("BLINDLABS_PROJECT", "project"),
    ("BLINDLABS_PARTITION", "partition_id"),
)
CLI_PROG = "blindcore"
CLI_DOUBLE_DASH = "--"
JSON_INDENT = 2

"""
Pydantic schemas for DNSMon API.
Shared across all route modules.
"""

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, ClassVar, Dict, Literal, Optional, List, Tuple, Union, get_args, get_origin

from pydantic import AfterValidator, BaseModel, Field as PydanticField, ValidationInfo, field_validator, model_validator

from .classification import _DOMAIN_RE
from .countries import COUNTRY_CODE_PATTERN, COUNTRY_NAMES
from .utils import require_ip, split_csv


def _validate_domain_list(domains):
    if domains is None:
        return domains
    cleaned = []
    for raw in domains:
        d = raw.strip().strip('.').lower()
        if not d:
            raise ValueError("domain cannot be empty")
        if len(d) > 255:
            raise ValueError(f"domain too long (max 255): {raw!r}")
        if '*' in d:
            raise ValueError(f"wildcard domains are not supported: {raw!r}")
        if '.' not in d or not _DOMAIN_RE.match(d):
            raise ValueError(f"invalid domain: {raw!r}")
        cleaned.append(d)
    return cleaned


_COUNTRY_CODE_RE = re.compile(COUNTRY_CODE_PATTERN)


def _validate_match_countries(value: Optional[str]) -> Optional[str]:
    """Normalise to upper-case, de-duplicated codes in first-seen order; blank clears.

    The ASCII-only regex matters: str.isalpha() and \\w accept letters from other scripts.
    """
    if value is None or not value.strip():
        return None
    codes = []
    for raw in value.split(','):
        code = raw.strip()
        if not _COUNTRY_CODE_RE.fullmatch(code):
            raise ValueError(f"invalid country code in match_countries: {code!r}; "
                             "use comma-separated two-letter codes such as CN,RU")
        code = code.upper()
        if code not in COUNTRY_NAMES:
            raise ValueError(f"unknown country code in match_countries: {code!r}")
        codes.append(code)
    return ','.join(dict.fromkeys(codes))


MAX_RULE_CATEGORIES = 20
MAX_CATEGORY_NAME_LENGTH = 50  # AppDefinition.category is String(50)


def _reject_comma(name: str) -> str:
    # Alert rules store their categories comma-separated, so such a name could never be matched.
    if ',' in name:
        raise ValueError("Category name must not contain a comma")
    return name


CategoryName = Annotated[str, PydanticField(max_length=MAX_CATEGORY_NAME_LENGTH), AfterValidator(_reject_comma)]


def _validate_match_categories(value: Optional[str]) -> Optional[str]:
    """Trimmed names, de-duplicated case-insensitively in first-seen order; blank clears.

    Names are not checked against the known categories: a feed can drop one later
    and the rule must still load.
    """
    names = {}
    for name in split_csv(value):
        names.setdefault(name.lower(), name)
    if not names:
        return None
    if len(names) > MAX_RULE_CATEGORIES:
        raise ValueError(f"match_categories allows at most {MAX_RULE_CATEGORIES} categories")
    for name in names.values():
        if len(name) > MAX_CATEGORY_NAME_LENGTH:
            raise ValueError(f"category name in match_categories is longer than "
                             f"{MAX_CATEGORY_NAME_LENGTH} characters: {name[:20]!r}...")
    return ','.join(names.values())


def _validate_exclude_client_ips(value: Optional[str]) -> Optional[str]:
    """Reject exclude entries that would silently never match.

    Mirrors the AlertEngine matcher's classification: a `/` entry must be a
    valid CIDR and a bare token must be a valid IP; wildcard patterns
    (containing `*`/`?`) are accepted as-is. Raises so a malformed entry is
    surfaced at save time instead of being persisted as a dead exclusion.
    """
    if not value:
        return value
    for raw in value.split(','):
        entry = raw.strip()
        if not entry:
            continue
        if '/' in entry:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise ValueError(f"invalid CIDR in exclude_client_ips: {entry!r}")
        elif '*' in entry or '?' in entry:
            continue
        else:
            try:
                ipaddress.ip_address(entry)
            except ValueError:
                raise ValueError(f"invalid IP in exclude_client_ips: {entry!r}")
    return value


MatchStatus = Literal['any', 'blocked', 'allowed']


# ============================================================================
# Query Schemas
# ============================================================================

class GeoInfo(BaseModel):
    country: Optional[str] = None
    country_name: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[int] = None
    org: Optional[str] = None


class QueryResponse(BaseModel):
    id: int
    timestamp: str
    domain: str
    client_ip: str
    client_hostname: Optional[str]
    query_type: Optional[str]
    status: Optional[str]
    server: str
    app_name: Optional[str] = None
    category: Optional[str] = None
    threat_type: Optional[str] = None
    answer_ips: Optional[List[str]] = None
    answer_cnames: Optional[List[str]] = None
    answer_countries: Optional[List[str]] = None
    answer_geo: Optional[Dict[str, GeoInfo]] = None

    class Config:
        from_attributes = True


class GeoipStatus(BaseModel):
    configured: bool
    account_id: Optional[str] = None
    has_license_key: bool
    license_key_length: Optional[int] = None
    license_key_last4: Optional[str] = None
    last_checked_at: Optional[datetime] = None
    last_updated_at: Optional[datetime] = None
    city_build: Optional[int] = None
    asn_build: Optional[int] = None
    last_status: Optional[str] = None
    last_error: Optional[str] = None


class GeoipCountry(BaseModel):
    code: str
    name: str


class GeoipUpdateResult(GeoipStatus):
    refresh_started: bool = False


class GeoipUpdate(BaseModel):
    account_id: Optional[str] = PydanticField(default=None, max_length=20)
    # No max_length or pattern: pydantic's 422 echoes the rejected input, and
    # this one is a secret. The route validates it instead.
    license_key: Optional[str] = None
    clear: bool = False

    @field_validator('account_id', mode='before')
    @classmethod
    def clean_account_id(cls, v):
        if isinstance(v, str):
            v = v.strip() or None
            if v is not None and not (v.isascii() and v.isdigit()):
                raise ValueError("account_id must be digits only")
        return v


class PdnsDomainRow(BaseModel):
    domain: str
    first_seen: str
    last_seen: str
    count: int
    servers: List[str]


class PdnsClientRow(BaseModel):
    client_ip: str
    client_hostname: Optional[str]
    count: int
    last_seen: str


class PdnsIpResponse(BaseModel):
    ip: str
    domains: List[PdnsDomainRow]
    clients: List[PdnsClientRow]
    geo: Optional[GeoInfo] = None


class PdnsIpRow(BaseModel):
    ip: str
    first_seen: str
    last_seen: str
    count: int
    geo: Optional[GeoInfo] = None


class PdnsCnameRow(BaseModel):
    cname: str
    first_seen: str
    last_seen: str
    count: int


class PdnsDomainResponse(BaseModel):
    domain: str
    ips: List[PdnsIpRow]
    cnames: List[PdnsCnameRow]
    has_answer_data: bool


RESOLVE_BATCH_MAX = 200
# netdash and DNSMon may run on different hosts; a slightly-ahead clock is not an error.
RESOLVE_CLOCK_SKEW = timedelta(minutes=5)


def require_resolvable_time(at: datetime) -> datetime:
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    try:
        at.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("'at' is outside the supported date range")
    if at > datetime.now(timezone.utc) + RESOLVE_CLOCK_SKEW:
        raise ValueError("'at' is in the future")
    return at


class PdnsResolveItem(BaseModel):
    client: Optional[str] = None
    ip: str
    at: Optional[datetime] = None

    @field_validator('ip', 'client')
    @classmethod
    def validate_ips(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else require_ip(v)

    @field_validator('at')
    @classmethod
    def validate_at(cls, v: Optional[datetime]) -> Optional[datetime]:
        return None if v is None else require_resolvable_time(v)


class PdnsResolveRequest(BaseModel):
    items: List[PdnsResolveItem] = PydanticField(max_length=RESOLVE_BATCH_MAX)


class PdnsResolveResult(BaseModel):
    match: Literal['client', 'any', 'none']
    domain: Optional[str] = None
    query_time: Optional[str] = None
    age_seconds: Optional[int] = None
    server: Optional[str] = None
    client_ip: Optional[str] = None
    cname_chain: Optional[List[str]] = None
    geo: Optional[GeoInfo] = None


class PdnsResolveResponse(BaseModel):
    results: List[PdnsResolveResult]


class QueryContextResponse(BaseModel):
    anchor: Optional[QueryResponse]
    center: str
    client_ip: str
    scope: str
    window: int
    before: List[QueryResponse]
    after: List[QueryResponse]
    truncated_before: bool
    truncated_after: bool


class QuerySearchParams(BaseModel):
    domain: Optional[str] = None
    client_ip: Optional[str] = None
    client_hostname: Optional[str] = None
    server: Optional[str] = None
    from_date: Optional[datetime] = None
    to_date: Optional[datetime] = None
    limit: int = 100
    offset: int = 0


# ============================================================================
# Alert Rule Schemas
# ============================================================================

class AlertRuleCreate(BaseModel):
    name: str = PydanticField(max_length=100)
    description: Optional[str] = PydanticField(default=None, max_length=500)
    domain_pattern: Optional[str] = PydanticField(default=None, max_length=5000)
    client_ip_pattern: Optional[str] = PydanticField(default=None, max_length=500)
    client_hostname_pattern: Optional[str] = PydanticField(default=None, max_length=500)
    exclude_domains: Optional[str] = PydanticField(default=None, max_length=5000)
    exclude_client_ips: Optional[str] = PydanticField(default=None, max_length=5000)
    cooldown_minutes: int = PydanticField(default=5, ge=0, le=10080)  # 0 to 7 days
    match_status: MatchStatus = 'any'
    match_threat: bool = False
    match_countries: Optional[str] = PydanticField(default=None, max_length=500)
    match_categories: Optional[str] = PydanticField(default=None, max_length=1100)
    enabled: bool = True

    @field_validator('exclude_client_ips')
    @classmethod
    def check_exclude_client_ips(cls, v):
        return _validate_exclude_client_ips(v)

    @field_validator('match_countries')
    @classmethod
    def check_match_countries(cls, v):
        return _validate_match_countries(v)

    @field_validator('match_categories')
    @classmethod
    def check_match_categories(cls, v):
        return _validate_match_categories(v)


class RejectsExplicitNulls(BaseModel):
    """Partial-update base that refuses JSON null for response-required fields.

    Persisting a null for a field the response declares non-Optional writes a
    row the list endpoint can no longer serialise, taking down every caller —
    not just the one that sent it. _NOT_NULL_FIELDS is populated from the paired
    response model, so a new non-Optional response field is protected
    automatically.
    """

    _NOT_NULL_FIELDS: ClassVar[Tuple[str, ...]] = ()

    @model_validator(mode='before')
    @classmethod
    def reject_explicit_null_for_required(cls, data):
        if isinstance(data, dict):
            for key in cls._NOT_NULL_FIELDS:
                if key in data and data[key] is None:
                    raise ValueError(f"{key} cannot be null; omit the field to leave it unchanged")
        return data


class AlertRuleUpdate(RejectsExplicitNulls):
    name: Optional[str] = PydanticField(default=None, max_length=100)
    description: Optional[str] = PydanticField(default=None, max_length=500)
    domain_pattern: Optional[str] = PydanticField(default=None, max_length=5000)
    client_ip_pattern: Optional[str] = PydanticField(default=None, max_length=500)
    client_hostname_pattern: Optional[str] = PydanticField(default=None, max_length=500)
    exclude_domains: Optional[str] = PydanticField(default=None, max_length=5000)
    exclude_client_ips: Optional[str] = PydanticField(default=None, max_length=5000)
    cooldown_minutes: Optional[int] = PydanticField(default=None, ge=0, le=10080)
    match_status: Optional[MatchStatus] = None
    match_threat: Optional[bool] = None
    match_countries: Optional[str] = PydanticField(default=None, max_length=500)
    match_categories: Optional[str] = PydanticField(default=None, max_length=1100)
    enabled: Optional[bool] = None

    @field_validator('exclude_client_ips')
    @classmethod
    def check_exclude_client_ips(cls, v):
        return _validate_exclude_client_ips(v)

    @field_validator('match_countries', 'match_categories', mode='before')
    @classmethod
    def reject_null_clearable_list(cls, v, info: ValidationInfo):
        # Only an explicit null reaches a field validator (defaults are not validated).
        # Clearing is spelled '', so a client that sends null by mistake is told rather
        # than silently wiping the rule's condition.
        if v is None:
            raise ValueError(f"{info.field_name} cannot be null; send '' to clear it or omit the field")
        return v

    @field_validator('match_countries')
    @classmethod
    def check_match_countries(cls, v):
        return _validate_match_countries(v)

    @field_validator('match_categories')
    @classmethod
    def check_match_categories(cls, v):
        return _validate_match_categories(v)


class AlertRuleResponse(BaseModel):
    id: int
    name: str
    description: Optional[str]
    domain_pattern: Optional[str]
    client_ip_pattern: Optional[str]
    client_hostname_pattern: Optional[str]
    exclude_domains: Optional[str]
    exclude_client_ips: Optional[str]
    cooldown_minutes: int
    match_status: MatchStatus
    match_threat: bool
    match_countries: Optional[str]
    match_categories: Optional[str] = None
    enabled: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

    @field_validator('created_at', 'updated_at', mode='after')
    @classmethod
    def coerce_to_utc(cls, v: datetime) -> datetime:
        # DateTime(timezone=True) columns return tz-aware datetimes from PG; this
        # guards against naive datetimes leaking in from other call sites.
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


def _response_required_field_names(response_cls: type) -> Tuple[str, ...]:
    """Names of fields whose annotation does not accept None."""
    out = []
    for name, field in response_cls.model_fields.items():
        ann = field.annotation
        # Detect Optional[X] / Union[..., None] by checking the type args.
        if get_origin(ann) is Union and type(None) in get_args(ann):
            continue
        out.append(name)
    return tuple(out)


def _bind_not_null_fields(update_cls, response_cls) -> None:
    """Protect every field the response declares non-Optional and the update accepts,
    so adding a non-Optional response field extends the guard automatically."""
    required = set(_response_required_field_names(response_cls))
    update_cls._NOT_NULL_FIELDS = tuple(sorted(required & set(update_cls.model_fields.keys())))


_bind_not_null_fields(AlertRuleUpdate, AlertRuleResponse)


# ============================================================================
# Stats Schemas
# ============================================================================

class StatsResponse(BaseModel):
    queries_last_24h: int
    blocks_last_24h: int


class StatisticsResponse(BaseModel):
    """Comprehensive statistics response"""
    # Query Overview
    queries_today: int
    queries_week: int
    queries_month: int
    queries_total: int
    queries_period: int  # Total queries for the active period/custom range
    blocked_period: int
    blocked_percentage: float

    # Time Series
    queries_hourly: List[dict]
    queries_daily: List[dict]

    # Top Lists
    top_domains: List[dict]
    top_blocked_domains: List[dict]
    top_clients: List[dict]

    # Per Server
    queries_by_server: List[dict]

    # Client Insights
    unique_clients: int
    most_active_client: Optional[dict]
    new_clients_24h: int


# ============================================================================
# Authentication Schemas
# ============================================================================

class LoginRequest(BaseModel):
    username: str = PydanticField(min_length=1, max_length=100)
    password: str = PydanticField(min_length=1, max_length=255)


class SetupRequest(BaseModel):
    username: str = PydanticField(min_length=3, max_length=100)
    password: str = PydanticField(min_length=8, max_length=255)
    email: Optional[str] = PydanticField(default=None, max_length=255)

    @field_validator('username')
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not re.match(r'^[a-zA-Z0-9_-]+$', v):
            raise ValueError("Username can only contain letters, numbers, underscores, and hyphens")
        return v.lower()

    @field_validator('email')
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == '':
            return None
        if not re.match(r'^[^@]+@[^@]+\.[^@]+$', v):
            raise ValueError("Invalid email format")
        return v.lower()


class UserResponse(BaseModel):
    id: int
    username: str
    email: Optional[str]
    display_name: Optional[str]
    is_active: bool
    is_admin: bool
    oidc_provider: Optional[str]
    oidc_provider_display: Optional[str] = None
    has_local_password: bool
    created_at: Optional[str]
    last_login_at: Optional[str]


class AuthCheckResponse(BaseModel):
    authenticated: bool
    user: Optional[UserResponse]
    setup_complete: bool


class UserCreate(BaseModel):
    username: str = PydanticField(min_length=3, max_length=100)
    password: Optional[str] = PydanticField(default=None, min_length=8, max_length=255)
    email: Optional[str] = PydanticField(default=None, max_length=255)
    display_name: Optional[str] = PydanticField(default=None, max_length=255)
    is_admin: bool = False

    @field_validator('username')
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not re.match(r'^[a-zA-Z0-9_-]+$', v):
            raise ValueError("Username can only contain letters, numbers, underscores, and hyphens")
        return v.lower()


class UserUpdate(BaseModel):
    email: Optional[str] = PydanticField(default=None, max_length=255)
    display_name: Optional[str] = PydanticField(default=None, max_length=255)
    password: Optional[str] = PydanticField(default=None, min_length=8, max_length=255)
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None


# ============================================================================
# OIDC Provider Schemas
# ============================================================================

class OIDCProviderPublic(BaseModel):
    """Public OIDC provider info for login page"""
    name: str
    display_name: str


class OIDCProviderResponse(BaseModel):
    """Full OIDC provider info (admin)"""
    id: int
    name: str
    display_name: str
    issuer_url: str
    client_id: str
    client_secret: str  # Will be masked
    scopes: str
    username_claim: str
    email_claim: str
    display_name_claim: str
    groups_claim: Optional[str]
    admin_group: Optional[str]
    enabled: bool
    display_order: int
    created_at: Optional[str]
    updated_at: Optional[str]


class OIDCProviderCreate(BaseModel):
    name: str = PydanticField(min_length=1, max_length=100)
    display_name: str = PydanticField(min_length=1, max_length=255)
    issuer_url: str = PydanticField(min_length=1, max_length=500)
    client_id: str = PydanticField(min_length=1, max_length=255)
    client_secret: str = PydanticField(min_length=1, max_length=10000)
    scopes: str = 'openid profile email'
    username_claim: str = 'preferred_username'
    email_claim: str = 'email'
    display_name_claim: str = 'name'
    groups_claim: Optional[str] = None
    admin_group: Optional[str] = None
    enabled: bool = True
    display_order: int = 0

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not re.match(r'^[a-z0-9_-]+$', v):
            raise ValueError("Name can only contain lowercase letters, numbers, underscores, and hyphens")
        return v.lower()

    @field_validator('issuer_url')
    @classmethod
    def validate_issuer_url(cls, v: str) -> str:
        if not v.startswith('http://') and not v.startswith('https://'):
            raise ValueError("Issuer URL must start with http:// or https://")
        return v.rstrip('/')


class OIDCProviderUpdate(BaseModel):
    display_name: Optional[str] = PydanticField(default=None, max_length=255)
    issuer_url: Optional[str] = PydanticField(default=None, max_length=500)
    client_id: Optional[str] = PydanticField(default=None, max_length=255)
    client_secret: Optional[str] = PydanticField(default=None, max_length=10000)
    scopes: Optional[str] = None
    username_claim: Optional[str] = None
    email_claim: Optional[str] = None
    display_name_claim: Optional[str] = None
    groups_claim: Optional[str] = None
    admin_group: Optional[str] = None
    enabled: Optional[bool] = None
    display_order: Optional[int] = None


# ============================================================================
# Settings Schemas
# ============================================================================

class AppSettingUpdate(BaseModel):
    value: str = PydanticField(max_length=65536)


VALID_SERVER_TYPES = {'pihole', 'adguard', 'technitium'}
VALID_EXTRA_CONFIG_KEYS = {'log_app_name', 'log_app_class_path'}


def _check_server_type(v: Optional[str]) -> Optional[str]:
    if v is not None and v not in VALID_SERVER_TYPES:
        raise ValueError(f"server_type must be one of: {', '.join(sorted(VALID_SERVER_TYPES))}")
    return v


def _check_extra_config(v: Optional[dict]) -> Optional[dict]:
    if v is not None:
        unknown = set(v.keys()) - VALID_EXTRA_CONFIG_KEYS
        if unknown:
            raise ValueError(f"Unknown extra_config keys: {unknown}")
        cleaned = {}
        for key, val in v.items():
            if not isinstance(val, str):
                raise ValueError(f"extra_config values must be strings, got {type(val).__name__} for '{key}'")
            if val.strip():
                cleaned[key] = val.strip()
        return cleaned or None
    return v


def _check_url(v: Optional[str]) -> Optional[str]:
    if v is not None:
        if not v.startswith('http://') and not v.startswith('https://'):
            raise ValueError("URL must start with http:// or https://")
        v = v.rstrip('/')
    return v


class PiholeServerCreate(BaseModel):
    name: str = PydanticField(max_length=100)
    url: str = PydanticField(max_length=255)
    password: str = PydanticField(max_length=10000)
    username: Optional[str] = PydanticField(default=None, max_length=100)
    server_type: str = 'pihole'
    skip_ssl_verify: bool = False
    extra_config: Optional[dict] = None
    enabled: bool = True
    is_source: bool = False
    sync_enabled: bool = False

    @field_validator('url')
    @classmethod
    def validate_url(cls, v: str) -> str:
        if not v.startswith('http://') and not v.startswith('https://'):
            raise ValueError("URL must start with http:// or https://")
        return v.rstrip('/')

    validate_server_type = field_validator('server_type')(_check_server_type)
    validate_extra_config = field_validator('extra_config')(_check_extra_config)


class PiholeServerUpdate(BaseModel):
    name: Optional[str] = PydanticField(default=None, max_length=100)
    url: Optional[str] = PydanticField(default=None, max_length=255)
    password: Optional[str] = PydanticField(default=None, max_length=10000)
    username: Optional[str] = None
    server_type: Optional[str] = None
    skip_ssl_verify: Optional[bool] = None
    extra_config: Optional[dict] = None
    enabled: Optional[bool] = None
    display_order: Optional[int] = None
    is_source: Optional[bool] = None
    sync_enabled: Optional[bool] = None

    validate_url = field_validator('url')(_check_url)
    validate_server_type = field_validator('server_type')(_check_server_type)
    validate_extra_config = field_validator('extra_config')(_check_extra_config)


class SettingsResponse(BaseModel):
    app_settings: dict
    servers: List[dict]


# ============================================================================
# Domain Schemas
# ============================================================================

class DomainRequest(BaseModel):
    domain: str = PydanticField(min_length=1, max_length=255)

    @field_validator('domain')
    @classmethod
    def validate_domain(cls, v: str) -> str:
        """Validate domain is not empty and strip whitespace"""
        v = v.strip()
        if not v:
            raise ValueError("Domain cannot be empty")
        return v


# ============================================================================
# Blocking Schemas
# ============================================================================

class BlockingSetRequest(BaseModel):
    enabled: bool
    duration_minutes: Optional[int] = PydanticField(default=None, ge=1, le=1440)


# ============================================================================
# API Key Schemas
# ============================================================================

class ApiKeyCreate(BaseModel):
    name: str = PydanticField(min_length=1, max_length=100)
    is_admin: bool = False
    expires_at: Optional[datetime] = None

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Name cannot be blank")
        if not re.match(r'^[a-zA-Z0-9 _-]+$', v):
            raise ValueError("Name can only contain letters, numbers, spaces, underscores, and hyphens")
        return v

    @field_validator('expires_at')
    @classmethod
    def validate_expires_at(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is not None:
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            if v <= datetime.now(timezone.utc) + timedelta(minutes=1):
                raise ValueError("Expiration date must be at least 1 minute in the future")
        return v


# ============================================================================
# Classification / Insights Schemas
# ============================================================================

class AppUsage(BaseModel):
    app_name: str
    category: Optional[str]
    total: int
    blocked: int


class CategoryUsage(BaseModel):
    category: str
    total: int
    blocked: int


class DomainUsage(BaseModel):
    domain: str
    total: int
    blocked: int
    threat_type: Optional[str] = None


class ClassifySuggestions(BaseModel):
    app_names: List[str]
    categories: List[str]


class ClassifyRequest(BaseModel):
    domain: str = PydanticField(min_length=1, max_length=255)
    app_name: Optional[str] = PydanticField(default=None, max_length=150)
    category: Optional[CategoryName] = None
    scope: str = PydanticField(default='registrable')

    @field_validator('scope')
    @classmethod
    def _valid_scope(cls, v: str) -> str:
        if v not in ('registrable', 'exact'):
            raise ValueError("scope must be 'registrable' or 'exact'")
        return v

    @model_validator(mode='after')
    def _require_label(self):
        if not (self.app_name and self.app_name.strip()) and not (self.category and self.category.strip()):
            raise ValueError("Provide an app_name and/or a category")
        return self


class AppDefinitionCreate(BaseModel):
    name: str = PydanticField(max_length=150)
    category: Optional[CategoryName] = None
    domains: List[str] = PydanticField(min_length=1)
    enabled: bool = True

    @field_validator('domains')
    @classmethod
    def _check_domains(cls, v):
        return _validate_domain_list(v)


class AppDefinitionUpdate(BaseModel):
    name: Optional[str] = PydanticField(default=None, max_length=150)
    category: Optional[CategoryName] = None
    domains: Optional[List[str]] = PydanticField(default=None, min_length=1)
    enabled: Optional[bool] = None

    @field_validator('domains')
    @classmethod
    def _check_domains(cls, v):
        return _validate_domain_list(v)


class AppDefinitionResponse(BaseModel):
    id: int
    slug: str
    name: str
    category: Optional[str]
    source: str
    icon_svg: Optional[str]
    enabled: bool
    domains: List[str]
    domain_count: int = 0
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

    @field_validator('created_at', 'updated_at', mode='after')
    @classmethod
    def coerce_to_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class FeedStatusResponse(BaseModel):
    manual_app_count: int
    labeled_domain_count: int
    last_refreshed_at: Optional[datetime]


class InsightSourceResponse(BaseModel):
    id: int
    name: str
    url: str
    kind: str
    category: Optional[str]
    format: str
    license: Optional[str]
    enabled: bool
    has_api_key: bool
    requires_api_key: bool
    last_fetched_at: Optional[datetime]
    last_status: Optional[str]
    last_error: Optional[str]
    domain_count: Optional[int]
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

    @field_validator('last_fetched_at', 'created_at', 'updated_at', mode='after')
    @classmethod
    def coerce_to_utc(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is not None and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class InsightSourceUpdate(RejectsExplicitNulls):
    enabled: Optional[bool] = None
    # No max_length: pydantic's 422 echoes the rejected input, and this one
    # is a secret. The route bounds it instead.
    api_key: Optional[str] = None


_bind_not_null_fields(InsightSourceUpdate, InsightSourceResponse)


IP_EXPORT_NAME_RE = re.compile(r'^[a-z0-9][a-z0-9-]*$')
IP_EXPORT_MAX_KEYWORDS = 100
# A full DNS name, so a domain excluded in one click from the preview always fits.
IP_EXPORT_MAX_KEYWORD_LENGTH = 253

IpExportName = Annotated[str, PydanticField(min_length=1, max_length=64)]
IpExportCategory = Annotated[str, PydanticField(min_length=1, max_length=50)]
IpExportDays = Annotated[int, PydanticField(ge=1, le=90)]


def _normalise_ip_export_name(v: str) -> str:
    v = v.strip().lower()
    if not IP_EXPORT_NAME_RE.match(v):
        raise ValueError("Name must use lowercase letters, digits and hyphens, and start with a letter or digit")
    return v


def _normalise_exclude(v: List[str]) -> List[str]:
    # The editor shows keywords comma-separated, so a comma inside one would split into two on the next save.
    if any(',' in k for k in v):
        raise ValueError("Exclude keywords must not contain commas")
    keywords = list(dict.fromkeys(k.strip().lower() for k in v if k.strip()))
    if len(keywords) > IP_EXPORT_MAX_KEYWORDS:
        raise ValueError(f"At most {IP_EXPORT_MAX_KEYWORDS} exclude keywords")
    if any(len(k) > IP_EXPORT_MAX_KEYWORD_LENGTH for k in keywords):
        raise ValueError(f"Exclude keywords must be at most {IP_EXPORT_MAX_KEYWORD_LENGTH} characters")
    return keywords


class IpExportPreview(BaseModel):
    category: IpExportCategory
    exclude: List[str] = PydanticField(default_factory=list)
    prefix24: bool = False
    days: IpExportDays = 30

    _check_exclude = field_validator('exclude')(_normalise_exclude)


class IpExportCreate(IpExportPreview):
    name: IpExportName

    _check_name = field_validator('name')(_normalise_ip_export_name)


class IpExportUpdate(RejectsExplicitNulls):
    name: Optional[IpExportName] = None
    category: Optional[IpExportCategory] = None
    exclude: Optional[List[str]] = None
    prefix24: Optional[bool] = None
    days: Optional[IpExportDays] = None

    _check_name = field_validator('name')(_normalise_ip_export_name)
    _check_exclude = field_validator('exclude')(_normalise_exclude)


IpExportUpdate._NOT_NULL_FIELDS = tuple(IpExportUpdate.model_fields)

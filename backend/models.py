import hashlib
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text, Index, BigInteger, ForeignKey, JSON, text
from sqlalchemy.dialects.postgresql import ARRAY, INET
from sqlalchemy.orm import declarative_base

from .constants import THREAT_SOURCES

Base = declarative_base()


def utcnow():
    """Helper function for default timezone-aware timestamps"""
    return datetime.now(timezone.utc)


class Query(Base):
    """DNS Query log entry"""
    __tablename__ = "queries"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    domain = Column(String(255), nullable=False, index=True)
    client_ip = Column(String(45), nullable=False, index=True)  # IPv6 can be up to 45 chars
    client_hostname = Column(String(255), nullable=True, index=True)
    query_type = Column(String(10), nullable=True)  # A, AAAA, PTR, etc.
    status = Column(String(50), nullable=True)  # blocked, allowed, etc.
    server = Column(String(100), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    # NULL: the server can't report answers (Pi-hole, or rows from before answers were
    # stored). Empty: it answered with no addresses (NXDOMAIN, NODATA, blocked).
    answer_ips = Column(ARRAY(INET), nullable=True)
    answer_cnames = Column(ARRAY(Text), nullable=True)
    # NULL: not looked up (no City database, a server without answers, a query answered with
    # no addresses, or a row from before countries were stored). Empty: looked up, and no
    # answer address had a country.
    answer_countries = Column(ARRAY(String(2)), nullable=True)

    # Composite indexes for common query patterns
    __table_args__ = (
        Index('idx_queries_timestamp_domain', 'timestamp', 'domain'),
        Index('idx_queries_timestamp_client', 'timestamp', 'client_ip'),
        Index('idx_queries_pihole_timestamp', 'server', 'timestamp'),
        Index('idx_queries_timestamp_status', 'timestamp', 'status'),
        Index('idx_queries_unique', 'timestamp', 'domain', 'client_ip', 'server', unique=True),
        Index('idx_queries_answer_ips', 'answer_ips', postgresql_using='gin'),
        Index('idx_queries_answer_cnames', 'answer_cnames', postgresql_using='gin'),
        Index('idx_queries_answer_countries', 'answer_countries', postgresql_using='gin'),
    )

    @property
    def answer_ip_strings(self):
        return [str(ip) for ip in self.answer_ips] if self.answer_ips is not None else None

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'domain': self.domain,
            'client_ip': self.client_ip,
            'client_hostname': self.client_hostname,
            'query_type': self.query_type,
            'status': self.status,
            'server': self.server,
            'answer_ips': self.answer_ip_strings,
            'answer_cnames': self.answer_cnames,
            'answer_countries': self.answer_countries,
        }


class QueryStatsHourly(Base):
    """Pre-aggregated hourly query statistics for fast dashboard queries"""
    __tablename__ = "query_stats_hourly"

    hour = Column(DateTime(timezone=True), primary_key=True)
    server = Column(String(100), primary_key=True)
    total = Column(Integer, nullable=False, default=0)
    blocked = Column(Integer, nullable=False, default=0)
    cached = Column(Integer, nullable=False, default=0)


class ClientStatsHourly(Base):
    """Pre-aggregated hourly per-client statistics"""
    __tablename__ = "client_stats_hourly"

    hour = Column(DateTime(timezone=True), primary_key=True)
    server = Column(String(100), primary_key=True)
    client_ip = Column(String(45), primary_key=True)
    client_hostname = Column(String(255), nullable=True)
    total = Column(Integer, nullable=False, default=0)
    blocked = Column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index('idx_csh_client_hour', 'client_ip', 'hour'),
    )


class DomainStatsHourly(Base):
    """Pre-aggregated hourly per-domain statistics"""
    __tablename__ = "domain_stats_hourly"

    hour = Column(DateTime(timezone=True), primary_key=True)
    server = Column(String(100), primary_key=True)
    domain = Column(String(255), primary_key=True)
    total = Column(Integer, nullable=False, default=0)
    blocked = Column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index('idx_dsh_domain_hour', 'domain', 'hour'),
    )


class AlertRule(Base):
    """Alert rule configuration"""
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)

    # Pattern matching - supports wildcards like *porn*, *.adult.*, etc.
    # Using Text to support long comma-separated lists
    domain_pattern = Column(Text, nullable=True)
    client_ip_pattern = Column(Text, nullable=True)
    client_hostname_pattern = Column(Text, nullable=True)

    # Exclusion patterns
    exclude_domains = Column(Text, nullable=True)  # JSON array of domains to exclude
    exclude_client_ips = Column(Text, nullable=True)  # comma-separated exact IP / wildcard / CIDR; matching clients are never alerted

    # Alert throttling
    cooldown_minutes = Column(Integer, default=5)  # Min time between batch alerts for same rule

    match_status = Column(String(20), nullable=False, default='any')
    # Composes with the pattern fields rather than replacing them.
    match_threat = Column(Boolean, nullable=False, default=False)
    # Comma-separated ISO 3166-1 alpha-2 codes; NULL means no country condition.
    match_countries = Column(Text, nullable=True)
    # Comma-separated category names; NULL means no category condition. Either a
    # category or a domain_pattern keyword satisfies the domain condition.
    match_categories = Column(Text, nullable=True)

    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'domain_pattern': self.domain_pattern,
            'client_ip_pattern': self.client_ip_pattern,
            'client_hostname_pattern': self.client_hostname_pattern,
            'exclude_domains': self.exclude_domains,
            'exclude_client_ips': self.exclude_client_ips,
            'cooldown_minutes': self.cooldown_minutes,
            'match_status': self.match_status,
            'match_threat': self.match_threat,
            'match_countries': self.match_countries,
            'match_categories': self.match_categories,
            'enabled': self.enabled,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class AlertHistory(Base):
    """Track when alerts were sent to prevent spam"""
    __tablename__ = "alert_history"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    alert_rule_id = Column(Integer, nullable=False, index=True)
    query_id = Column(BigInteger, nullable=False)
    triggered_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    notification_sent = Column(Boolean, default=False)
    notification_error = Column(Text, nullable=True)

    __table_args__ = (
        Index('idx_alert_history_rule_time', 'alert_rule_id', 'triggered_at'),
    )

    def to_dict(self):
        return {
            'id': self.id,
            'alert_rule_id': self.alert_rule_id,
            'query_id': self.query_id,
            'triggered_at': self.triggered_at.isoformat() if self.triggered_at else None,
            'notification_sent': self.notification_sent,
            'notification_error': self.notification_error,
        }


class AppSetting(Base):
    """Application settings stored in database"""
    __tablename__ = "app_settings"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=False)
    value_type = Column(String(20), default='string')  # string, int, bool, json
    description = Column(Text, nullable=True)
    requires_restart = Column(Boolean, default=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def get_typed_value(self):
        """Convert value to appropriate Python type with error handling"""
        import json
        import logging

        logger = logging.getLogger(__name__)

        # Handle None or empty values
        if self.value is None or self.value == '':
            if self.value_type == 'int':
                return 0
            elif self.value_type == 'bool':
                return False
            elif self.value_type == 'json':
                return None
            return ''

        try:
            if self.value_type == 'int':
                return int(self.value)
            elif self.value_type == 'bool':
                return self.value.lower() in ('true', '1', 'yes')
            elif self.value_type == 'json':
                parsed = json.loads(self.value)
                # Validate JSON structure for known settings
                if self.key == 'cors_origins':
                    if not isinstance(parsed, list):
                        raise ValueError(f"cors_origins must be a list, got {type(parsed)}")
                    if not all(isinstance(origin, str) for origin in parsed):
                        raise ValueError("cors_origins must be a list of strings")
                return parsed
            return self.value
        except (ValueError, AttributeError, json.JSONDecodeError) as e:
            logger.error(f"Error converting setting {self.key} (type={self.value_type}, value={self.value}): {e}")
            # Return safe defaults on error
            if self.value_type == 'int':
                return 0
            elif self.value_type == 'bool':
                return False
            elif self.value_type == 'json':
                return None
            return self.value  # Return string as-is for string type

    def to_dict(self):
        return {
            'key': self.key,
            'value': self.get_typed_value(),
            'value_type': self.value_type,
            'description': self.description,
            'requires_restart': self.requires_restart,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class PiholeServerModel(Base):
    """DNS ad-blocker server configuration stored in database"""
    __tablename__ = "servers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)
    url = Column(String(255), nullable=False)
    password = Column(Text, nullable=False)
    username = Column(String(100), nullable=True)  # For AdGuard Home (default: 'admin')
    server_type = Column(String(20), default='pihole')  # 'pihole', 'adguard', or 'technitium'
    skip_ssl_verify = Column(Boolean, default=False)  # Skip SSL certificate verification for self-signed certs
    extra_config = Column(JSON, nullable=True)  # Type-specific fields (e.g., Technitium log app name/class)
    enabled = Column(Boolean, default=True)
    display_order = Column(Integer, default=0)

    # Sync configuration
    is_source = Column(Boolean, default=False)  # Only one server should be the sync source
    sync_enabled = Column(Boolean, default=False)  # Whether to receive syncs (sync target)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)  # When last synced
    # Ingestion resumes here: the newest query the server returned, on the server's
    # clock. A page that fails to fetch or store doesn't move it, so that range is fetched
    # again; an oldest-first walk keeps the progress of the pages before the failure.
    ingested_until = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index('idx_servers_enabled', 'enabled', 'display_order'),
        Index('idx_servers_source', 'is_source'),  # For source server queries
        Index('idx_servers_sync', 'sync_enabled', 'enabled'),  # For target server queries
    )

    def to_dict(self, mask_password: bool = True):
        """
        Serialize to dictionary.

        Args:
            mask_password: If True (default), replace password with asterisks for security.
                          Set to False only for internal use (e.g., ingestion service).
        """
        return {
            'id': self.id,
            'name': self.name,
            'url': self.url,
            'password': '********' if mask_password else self.password,
            'username': self.username,
            'server_type': self.server_type or 'pihole',
            'skip_ssl_verify': self.skip_ssl_verify or False,
            'extra_config': self.extra_config or {},
            'enabled': self.enabled,
            'display_order': self.display_order,
            'is_source': self.is_source,
            'sync_enabled': self.sync_enabled,
            'last_synced_at': self.last_synced_at.isoformat() if self.last_synced_at else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class SettingsChangelog(Base):
    """Track settings changes for audit and restart detection"""
    __tablename__ = "settings_changelog"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    setting_key = Column(String(100), nullable=True, index=True)
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    change_type = Column(String(20), nullable=False)  # 'app_setting', 'server'
    requires_restart = Column(Boolean, default=False)
    changed_at = Column(DateTime(timezone=True), default=utcnow, index=True)

    def to_dict(self):
        return {
            'id': self.id,
            'setting_key': self.setting_key,
            'old_value': self.old_value,
            'new_value': self.new_value,
            'change_type': self.change_type,
            'requires_restart': self.requires_restart,
            'changed_at': self.changed_at.isoformat() if self.changed_at else None,
        }


class GeoipSettings(Base):
    """MaxMind GeoLite2 credentials and download status. Single row, id=1.
    Kept out of app_settings because GET /api/settings is readable by every user."""
    __tablename__ = "geoip_settings"

    id = Column(Integer, primary_key=True)
    account_id = Column(String(20), nullable=True)
    license_key = Column(Text, nullable=True)  # never serialised; see GeoipStatus.has_license_key
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    last_updated_at = Column(DateTime(timezone=True), nullable=True)
    city_build = Column(BigInteger, nullable=True)
    asn_build = Column(BigInteger, nullable=True)
    last_status = Column(String(10), nullable=True)  # ok|error
    last_error = Column(String(200), nullable=True)

    @property
    def configured(self) -> bool:
        return bool(self.account_id and self.license_key)


class SyncHistory(Base):
    """Track Pi-hole configuration sync operations"""
    __tablename__ = "sync_history"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    sync_type = Column(String(20), nullable=False)  # 'manual' or 'automatic'
    source_server_id = Column(Integer, nullable=False, index=True)
    target_server_ids = Column(Text, nullable=False)  # JSON array of server IDs
    status = Column(String(20), nullable=False)  # 'success', 'partial', 'failed'
    items_synced = Column(Text, nullable=True)  # JSON object with counts {adlists: 5, whitelist: 10, ...}
    errors = Column(Text, nullable=True)  # JSON array of error messages
    started_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('idx_sync_history_source_time', 'source_server_id', 'started_at'),
    )

    def to_dict(self):
        import json
        import logging

        logger = logging.getLogger(__name__)

        def safe_json_parse(value, default):
            if not value:
                return default
            try:
                return json.loads(value)
            except (json.JSONDecodeError, TypeError) as e:
                logger.error(f"Failed to parse JSON in SyncHistory.to_dict(): {e}, value: {value}")
                return default

        return {
            'id': self.id,
            'sync_type': self.sync_type,
            'source_server_id': self.source_server_id,
            'target_server_ids': safe_json_parse(self.target_server_ids, []),
            'status': self.status,
            'items_synced': safe_json_parse(self.items_synced, {}),
            'errors': safe_json_parse(self.errors, []),
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
        }


class BlockingOverride(Base):
    """Track blocking disable events for auto-re-enable functionality"""
    __tablename__ = "blocking_overrides"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    server_id = Column(Integer, ForeignKey('servers.id', ondelete='CASCADE'), nullable=False, index=True)
    disabled_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    auto_enable_at = Column(DateTime(timezone=True), nullable=True)  # null = manual re-enable only
    enabled_at = Column(DateTime(timezone=True), nullable=True)  # null = still disabled
    disabled_by = Column(String(50), default='user')  # 'user' or 'api'

    __table_args__ = (
        Index('idx_blocking_overrides_pending', 'auto_enable_at', 'enabled_at'),
    )

    def to_dict(self):
        return {
            'id': self.id,
            'server_id': self.server_id,
            'disabled_at': self.disabled_at.isoformat() if self.disabled_at else None,
            'auto_enable_at': self.auto_enable_at.isoformat() if self.auto_enable_at else None,
            'enabled_at': self.enabled_at.isoformat() if self.enabled_at else None,
            'disabled_by': self.disabled_by,
        }


class User(Base):
    """User account for authentication"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)

    # Identity
    username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=True, index=True)
    display_name = Column(String(255), nullable=True)

    # Local authentication (null for OIDC-only users)
    password_hash = Column(String(255), nullable=True)

    # OIDC linking
    oidc_provider = Column(String(100), nullable=True, index=True)  # e.g., 'authentik'
    oidc_subject = Column(String(255), nullable=True)  # 'sub' claim from OIDC

    # Status
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)

    # Timestamps
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('idx_users_oidc', 'oidc_provider', 'oidc_subject', unique=True,
              postgresql_where=Column('oidc_provider').isnot(None)),
    )

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'display_name': self.display_name,
            'is_active': self.is_active,
            'is_admin': self.is_admin,
            'oidc_provider': self.oidc_provider,
            'oidc_provider_display': None,
            'has_local_password': self.password_hash is not None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'last_login_at': self.last_login_at.isoformat() if self.last_login_at else None,
        }


class Session(Base):
    """User session for authentication state"""
    __tablename__ = "sessions"

    id = Column(String(64), primary_key=True)  # Random session token
    user_id = Column(Integer, ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)

    # Session metadata
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    last_activity_at = Column(DateTime(timezone=True), default=utcnow)

    # Security tracking
    ip_address = Column(String(45), nullable=True)  # IPv6 max length
    user_agent = Column(String(500), nullable=True)

    __table_args__ = (
        Index('idx_sessions_expires', 'expires_at'),
        Index('idx_sessions_user_activity', 'user_id', 'last_activity_at'),
    )

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'expires_at': self.expires_at.isoformat() if self.expires_at else None,
            'last_activity_at': self.last_activity_at.isoformat() if self.last_activity_at else None,
            'ip_address': self.ip_address,
        }


class OIDCProvider(Base):
    """OIDC provider configuration"""
    __tablename__ = "oidc_providers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)  # e.g., 'authentik'
    display_name = Column(String(255), nullable=False)  # e.g., 'Login with Authentik'

    # OIDC configuration
    issuer_url = Column(String(500), nullable=False)  # e.g., https://auth.example.com
    client_id = Column(String(255), nullable=False)
    client_secret = Column(Text, nullable=False)
    scopes = Column(String(500), default='openid profile email')

    # Claim mappings
    username_claim = Column(String(100), default='preferred_username')
    email_claim = Column(String(100), default='email')
    display_name_claim = Column(String(100), default='name')
    groups_claim = Column(String(100), nullable=True)  # e.g., 'groups'
    admin_group = Column(String(255), nullable=True)  # Group name that grants admin

    # Status
    enabled = Column(Boolean, default=True)
    display_order = Column(Integer, default=0)

    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def to_dict(self, mask_secret: bool = True):
        return {
            'id': self.id,
            'name': self.name,
            'display_name': self.display_name,
            'issuer_url': self.issuer_url,
            'client_id': self.client_id,
            'client_secret': '********' if mask_secret else self.client_secret,
            'scopes': self.scopes,
            'username_claim': self.username_claim,
            'email_claim': self.email_claim,
            'display_name_claim': self.display_name_claim,
            'groups_claim': self.groups_claim,
            'admin_group': self.admin_group,
            'enabled': self.enabled,
            'display_order': self.display_order,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


KEY_PREFIX_LENGTH = 12


class ApiKey(Base):
    """Standalone API key for programmatic access"""
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    key_prefix = Column(String(KEY_PREFIX_LENGTH), nullable=False)
    is_admin = Column(Boolean, default=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    @staticmethod
    def hash_key(raw_key: str) -> str:
        """Hash a raw API key using SHA-256."""
        return hashlib.sha256(raw_key.encode()).hexdigest()

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'key_prefix': self.key_prefix,
            'is_admin': self.is_admin,
            'expires_at': self.expires_at.isoformat() if self.expires_at else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_used_at': self.last_used_at.isoformat() if self.last_used_at else None,
        }


class NotificationChannel(Base):
    """Notification channel configuration for alerts"""
    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    channel_type = Column(String(50), nullable=False)  # telegram, pushover, ntfy, webhook, discord
    config = Column(JSON, nullable=False, default=dict)  # Channel-specific configuration
    message_template = Column(Text, nullable=True)  # Custom message template with variables
    enabled = Column(Boolean, default=True)

    # Failure tracking
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    last_error_at = Column(DateTime(timezone=True), nullable=True)
    consecutive_failures = Column(Integer, default=0)

    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index('idx_notification_channels_enabled', 'enabled'),
        Index('idx_notification_channels_type', 'channel_type'),
    )

    def to_dict(self, mask_secrets: bool = True):
        """
        Serialize to dictionary.

        Args:
            mask_secrets: If True (default), mask sensitive fields in config for security.
        """
        config = self.config or {}
        if mask_secrets:
            # Mask sensitive fields based on channel type
            masked_config = config.copy()
            sensitive_fields = ['bot_token', 'api_key', 'user_key', 'app_token', 'auth_token', 'password', 'secret', 'webhook_url']
            for field in sensitive_fields:
                if field in masked_config:
                    masked_config[field] = '********'
            config = masked_config

        return {
            'id': self.id,
            'name': self.name,
            'channel_type': self.channel_type,
            'config': config,
            'message_template': self.message_template,
            'enabled': self.enabled,
            'last_success_at': self.last_success_at.isoformat() if self.last_success_at else None,
            'last_error': self.last_error,
            'last_error_at': self.last_error_at.isoformat() if self.last_error_at else None,
            'consecutive_failures': self.consecutive_failures,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class AppDefinition(Base):
    """A known application/service (from the AdGuard feed, the bundled
    DNSMon list, or a manual user entry)."""
    __tablename__ = "app_definitions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    slug = Column(String(100), nullable=False)
    name = Column(String(150), nullable=False)
    category = Column(String(50), nullable=True)
    source = Column(String(20), nullable=False)  # adguard | dnsmon | v2fly | qfeeds | manual | blocklist
    icon_svg = Column(Text, nullable=True)
    enabled = Column(Boolean, default=True)
    is_category_only = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index('idx_app_def_source_slug', 'source', 'slug', unique=True),
    )

    def to_dict(self, domains=None, domain_count=None):
        return {
            'id': self.id,
            'slug': self.slug,
            'name': self.name,
            'category': self.category,
            'source': self.source,
            'icon_svg': self.icon_svg,
            'enabled': self.enabled,
            'is_category_only': self.is_category_only,
            'domains': domains if domains is not None else [],
            'domain_count': domain_count if domain_count is not None else len(domains or []),
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class AppDomain(Base):
    """A domain (suffix) belonging to an AppDefinition."""
    __tablename__ = "app_domains"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(255), nullable=False, index=True)
    app_id = Column(Integer, ForeignKey('app_definitions.id', ondelete='CASCADE'), nullable=False)
    is_wildcard = Column(Boolean, default=False)

    __table_args__ = (
        Index('idx_app_domains_app', 'app_id'),
    )


class DomainLabel(Base):
    """Resolved classification for a distinct domain observed in queries.

    One row per distinct domain. app_id/app_name/category are null for
    domains we have seen but could not match (honest 'uncategorized')."""
    __tablename__ = "domain_labels"

    domain = Column(String(255), primary_key=True)
    app_id = Column(Integer, ForeignKey('app_definitions.id', ondelete='SET NULL'), nullable=True)
    app_name = Column(String(150), nullable=True)
    category = Column(String(50), nullable=True)
    matched_source = Column(String(20), nullable=True)
    # Orthogonal to app/category: a domain can be both a known app and malicious.
    threat_type = Column(String(20), nullable=True)
    threat_source = Column(String(20), nullable=True)
    classified_at = Column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        # Flagged domains are a tiny fraction of the table; the partial index lets
        # the threats endpoint drive from them instead of scanning every label.
        Index('idx_domain_labels_threat', 'threat_type',
              postgresql_where=text('threat_type IS NOT NULL')),
    )

    def to_dict(self):
        return {
            'domain': self.domain,
            'app_id': self.app_id,
            'app_name': self.app_name,
            'category': self.category,
            'matched_source': self.matched_source,
            'threat_type': self.threat_type,
            'threat_source': self.threat_source,
            'classified_at': self.classified_at.isoformat() if self.classified_at else None,
        }


class IpExport(Base):
    """A named list of a category's answer IPs that a firewall alias fetches by name."""
    __tablename__ = "ip_exports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(64), unique=True, nullable=False)
    category = Column(String(50), nullable=False)
    exclude = Column(ARRAY(Text), nullable=False, default=list)
    prefix24 = Column(Boolean, nullable=False, default=False)
    days = Column(Integer, nullable=False, default=30)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'category': self.category,
            'exclude': list(self.exclude or []),
            'prefix24': self.prefix24,
            'days': self.days,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }


class InsightSource(Base):
    """A runtime-fetched classification feed: the AdGuard app list, the curated
    DNSMon list, or a themed blocklist. `kind` selects the parser and the target
    app_definitions source. Each row toggles from the Insight Sources panel."""
    __tablename__ = "insight_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    url = Column(String(2048), nullable=False)  # bounded so the unique index is btree-safe
    kind = Column(String(20), nullable=False, default='hosts')  # adguard | dnsmon | v2fly | qfeeds | hosts
    category = Column(String(50), nullable=True)  # set only for hosts (category-only) rows
    format = Column(String(20), nullable=False, default='domains')  # domains|hosts|adguard|json
    license = Column(String(50), nullable=True)
    enabled = Column(Boolean, default=True)
    api_key = Column(Text, nullable=True)  # never serialised; see has_api_key
    last_fetched_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(20), nullable=True)  # ok|error
    last_error = Column(String(200), nullable=True)
    domain_count = Column(Integer, nullable=True)
    # Anchors the shrink guard. Without it the guard ratchets: each accepted
    # refresh lowers the bar for the next one, so repeated halving drains a
    # feed to nothing while every step still reports ok.
    domain_count_high_water = Column(Integer, nullable=True)
    # Lets a genuine upstream cleanup past the guard: a smaller count that holds
    # across consecutive refreshes replaces the high-water mark.
    shrink_candidate_count = Column(Integer, nullable=True)
    shrink_candidate_since = Column(DateTime(timezone=True), nullable=True)
    shrink_streak = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index('idx_insight_sources_url', 'url', unique=True),
    )

    @property
    def requires_api_key(self) -> bool:
        """Mirrors THREAT_SOURCES so the frontend need not duplicate that set."""
        return self.kind in THREAT_SOURCES

    @property
    def has_api_key(self) -> bool:
        """Exposed in place of the key itself. The real boundary is
        InsightSourceResponse's field allowlist, which omits api_key — and must
        keep omitting it, since readonly users can read that endpoint."""
        return bool(self.api_key)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'url': self.url,
            'kind': self.kind,
            'category': self.category,
            'format': self.format,
            'license': self.license,
            'enabled': self.enabled,
            'has_api_key': self.has_api_key,
            'requires_api_key': self.requires_api_key,
            'last_fetched_at': self.last_fetched_at.isoformat() if self.last_fetched_at else None,
            'last_status': self.last_status,
            'last_error': self.last_error,
            'domain_count': self.domain_count,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }

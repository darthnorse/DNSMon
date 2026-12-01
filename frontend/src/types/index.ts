export interface Query {
  id: number;
  timestamp: string;
  domain: string;
  client_ip: string;
  client_hostname: string | null;
  query_type: string | null;
  status: string | null;
  server: string;
  app_name: string | null;
  category: string | null;
  threat_type: string | null;
  answer_ips: string[] | null;
  answer_cnames: string[] | null;
  answer_countries: string[] | null;
  answer_geo: Record<string, GeoInfo> | null;
}

export type ContextScope = 'device' | 'all';

export interface QueryContext {
  anchor: Query | null;
  center: string;
  client_ip: string;
  scope: ContextScope;
  window: number;
  before: Query[];
  after: Query[];
  truncated_before: boolean;
  truncated_after: boolean;
}

export interface QueryContextParams {
  query_id?: number;
  client_ip?: string;
  at?: string;
  domain?: string;
  window: number;
  scope: ContextScope;
}

export type MatchStatus = 'any' | 'blocked' | 'allowed';

export interface AlertRule {
  id: number;
  name: string;
  description: string | null;
  domain_pattern: string | null;
  client_ip_pattern: string | null;
  client_hostname_pattern: string | null;
  exclude_domains: string | null;
  exclude_client_ips: string | null;
  cooldown_minutes: number;
  match_status: MatchStatus;
  match_threat: boolean;
  match_countries: string | null;
  match_categories: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface AlertRuleCreate {
  name: string;
  description?: string;
  domain_pattern?: string;
  client_ip_pattern?: string;
  client_hostname_pattern?: string;
  exclude_domains?: string;
  exclude_client_ips?: string;
  cooldown_minutes?: number;
  match_status: MatchStatus;
  match_threat?: boolean;
  match_countries?: string;
  match_categories?: string;
  enabled?: boolean;
}

export interface Stats {
  queries_last_24h: number;
  blocks_last_24h: number;
}

export interface GeoInfo {
  country: string | null;
  country_name: string | null;
  city: string | null;
  asn: number | null;
  org: string | null;
}

export interface GeoipCountry {
  code: string;
  name: string;
}

export interface GeoipStatus {
  configured: boolean;
  account_id: string | null;
  has_license_key: boolean;
  license_key_length: number | null;
  license_key_last4: string | null;
  last_checked_at: string | null;
  last_updated_at: string | null;
  city_build: number | null;
  asn_build: number | null;
  last_status: string | null;
  last_error: string | null;
}

export interface GeoipUpdateResult extends GeoipStatus {
  refresh_started: boolean;
}

export interface GeoipUpdate {
  account_id?: string;
  license_key?: string;
  clear?: boolean;
}

export interface CountryStat {
  country: string;
  country_name: string | null;
  count: number;
}

export interface PdnsDomainRow {
  domain: string;
  first_seen: string;
  last_seen: string;
  count: number;
  servers: string[];
}

export interface PdnsClientRow {
  client_ip: string;
  client_hostname: string | null;
  count: number;
  last_seen: string;
}

export interface PdnsIpResponse {
  ip: string;
  domains: PdnsDomainRow[];
  clients: PdnsClientRow[];
  geo: GeoInfo | null;
}

export interface PdnsIpRow {
  ip: string;
  first_seen: string;
  last_seen: string;
  count: number;
  geo: GeoInfo | null;
}

export interface PdnsCnameRow {
  cname: string;
  first_seen: string;
  last_seen: string;
  count: number;
}

export interface PdnsDomainResponse {
  domain: string;
  ips: PdnsIpRow[];
  cnames: PdnsCnameRow[];
  has_answer_data: boolean;
}

export interface QuerySearchParams {
  search?: string;
  domain?: string;
  answer?: string;
  country?: string;
  client_ip?: string;
  client_hostname?: string;
  server?: string;
  servers?: string;
  from_date?: string;
  to_date?: string;
  limit?: number;
  offset?: number;
}

export type ServerType = 'pihole' | 'adguard' | 'technitium';

export interface ExtraConfig {
  log_app_name?: string;
  log_app_class_path?: string;
  [key: string]: string | undefined;
}

export interface PiholeServer {
  id: number;
  name: string;
  url: string;
  password: string;
  username: string | null;
  server_type: ServerType;
  skip_ssl_verify: boolean;
  extra_config: ExtraConfig | null;
  enabled: boolean;
  display_order: number;
  is_source: boolean;
  sync_enabled: boolean;
  last_synced_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PiholeServerCreate {
  name: string;
  url: string;
  password: string;
  username?: string;
  server_type?: ServerType;
  skip_ssl_verify?: boolean;
  extra_config?: ExtraConfig;
  enabled?: boolean;
  is_source?: boolean;
  sync_enabled?: boolean;
}

export interface AppSettingDetail {
  key: string;
  value: string | number | boolean | string[];
  value_type: string;
  description: string | null;
  requires_restart: boolean;
  updated_at: string | null;
}

export interface SettingsResponse {
  app_settings: Record<string, AppSettingDetail>;
  servers: PiholeServer[];
}

export interface DomainEntry {
  id?: number;
  domain: string;
  enabled: boolean;
  date_added?: string;
  date_modified?: string;
  comment?: string;
  groups?: number[];
}

export interface Statistics {
  queries_today: number;
  queries_week: number;
  queries_month: number;
  queries_total: number;
  queries_period: number;
  blocked_period: number;
  blocked_percentage: number;
  queries_hourly: Array<{ hour: string; queries: number; blocked: number }>;
  queries_daily: Array<{ date: string; queries: number; blocked: number }>;
  top_domains: Array<{ domain: string; count: number; app_name: string | null; category: string | null; threat_type: string | null }>;
  top_blocked_domains: Array<{ domain: string; count: number; app_name: string | null; category: string | null; threat_type: string | null }>;
  top_clients: Array<{ client_ip: string; client_hostname: string | null; count: number }>;
  queries_by_server: Array<{ server: string; queries: number; blocked: number; cached: number }>;
  unique_clients: number;
  most_active_client: { client_ip: string; client_hostname: string | null; count: number } | null;
  new_clients_24h: number;
}

export interface StatisticsParams {
  period?: string;
  servers?: string;
  clients?: string;
  from_date?: string;
  to_date?: string;
}

export type StatisticsClientsParams = Omit<StatisticsParams, 'clients'>;

export interface ClientInfo {
  client_ip: string;
  client_hostname: string | null;
  count: number;
}

export interface BlockingStatus {
  id: number;
  name: string;
  blocking: boolean | null;
  auto_enable_at: string | null;
  error?: string;
}

export interface BlockingStatusResponse {
  servers: BlockingStatus[];
}

export interface BlockingSetRequest {
  enabled: boolean;
  duration_minutes?: number;
}

export interface BlockingSetResponse {
  success: boolean;
  server_id?: number;
  blocking?: boolean;
  auto_enable_at?: string | null;
  results?: Array<{
    server_id: number;
    name: string;
    success: boolean;
    blocking?: boolean | null;
    error?: string;
  }>;
}

// ============================================================================
// Authentication Types
// ============================================================================

export interface User {
  id: number;
  username: string;
  email: string | null;
  display_name: string | null;
  is_active: boolean;
  is_admin: boolean;
  oidc_provider: string | null;
  oidc_provider_display: string | null;
  has_local_password: boolean;
  created_at: string | null;
  last_login_at: string | null;
}

export interface AuthCheckResponse {
  authenticated: boolean;
  user: User | null;
  setup_complete: boolean;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface SetupRequest {
  username: string;
  password: string;
  email?: string;
}

export interface UserCreate {
  username: string;
  password?: string;
  email?: string;
  display_name?: string;
  is_admin?: boolean;
}

export interface UserUpdate {
  email?: string;
  display_name?: string;
  password?: string;
  is_active?: boolean;
  is_admin?: boolean;
}

// ============================================================================
// OIDC Types
// ============================================================================

export interface OIDCProviderPublic {
  name: string;
  display_name: string;
}

export interface OIDCProvider {
  id: number;
  name: string;
  display_name: string;
  issuer_url: string;
  client_id: string;
  client_secret: string;
  scopes: string;
  username_claim: string;
  email_claim: string;
  display_name_claim: string;
  groups_claim: string | null;
  admin_group: string | null;
  enabled: boolean;
  display_order: number;
  created_at: string;
  updated_at: string;
}

export interface OIDCProviderCreate {
  name: string;
  display_name: string;
  issuer_url: string;
  client_id: string;
  client_secret: string;
  scopes?: string;
  username_claim?: string;
  email_claim?: string;
  display_name_claim?: string;
  groups_claim?: string;
  admin_group?: string;
  enabled?: boolean;
}

export interface OIDCProviderUpdate {
  display_name?: string;
  issuer_url?: string;
  client_id?: string;
  client_secret?: string;
  scopes?: string;
  username_claim?: string;
  email_claim?: string;
  display_name_claim?: string;
  groups_claim?: string;
  admin_group?: string;
  enabled?: boolean;
}

// ============================================================================
// Notification Channel Types
// ============================================================================

export type NotificationChannelType = 'telegram' | 'pushover' | 'ntfy' | 'webhook' | 'discord';

export interface NotificationChannel {
  id: number;
  name: string;
  channel_type: NotificationChannelType;
  config: Record<string, unknown>;
  message_template: string | null;
  enabled: boolean;
  last_success_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
  consecutive_failures: number;
  created_at: string;
  updated_at: string;
}

export interface NotificationChannelCreate {
  name: string;
  channel_type: NotificationChannelType;
  config: Record<string, unknown>;
  message_template?: string;
  enabled?: boolean;
}

export interface NotificationChannelUpdate {
  name?: string;
  config?: Record<string, unknown>;
  message_template?: string;
  enabled?: boolean;
}

export interface TemplateVariable {
  name: string;
  description: string;
  example: string;
}

export interface ChannelTypeConfigField {
  name: string;
  label: string;
  type: 'text' | 'password' | 'number' | 'select' | 'checkbox';
  required: boolean;
  placeholder?: string;
  options?: string[];
  description?: string;
}

export interface ChannelTypeInfo {
  type: NotificationChannelType;
  name: string;
  icon: string;
  config_fields: ChannelTypeConfigField[];
}

export interface TemplateVariablesResponse {
  variables: TemplateVariable[];
  default_template: string;
}

export interface ChannelTypesResponse {
  channel_types: ChannelTypeInfo[];
}

// ============================================================================
// API Key Types
// ============================================================================

export interface ApiKey {
  id: number;
  name: string;
  key_prefix: string;
  is_admin: boolean;
  expires_at: string | null;
  created_at: string | null;
  last_used_at: string | null;
}

export interface ApiKeyCreate {
  name: string;
  is_admin?: boolean;
  expires_at?: string;
}

export interface ApiKeyCreateResponse extends ApiKey {
  raw_key: string;
}

// ============================================================================
// DNS Classification / Insights Types
// ============================================================================

export interface AppUsage {
  app_name: string;
  category: string | null;
  total: number;
  blocked: number;
}

export interface CategoryUsage {
  category: string;
  total: number;
  blocked: number;
}

export interface ThreatSummary {
  total: number;
  top_domains: Array<{ domain: string; threat_type: string; count: number }>;
  top_clients: Array<{ client_ip: string; client_hostname: string | null; count: number }>;
}

export interface DomainUsage {
  domain: string;
  total: number;
  blocked: number;
  threat_type: string | null;
}

export interface DomainLabelInfo {
  domain: string;
  threat_type?: string | null;
  registrable: string;
  matched: boolean;
  app_name: string | null;
  category: string | null;
  matched_source: string | null;
}

export interface ClassifyRequest {
  domain: string;
  app_name?: string;
  category?: string;
  scope: 'registrable' | 'exact';
}

export interface ClassifySuggestions {
  app_names: string[];
  categories: string[];
}

export interface InsightsParams {
  period?: string;
  servers?: string;
  clients?: string;
  from_date?: string;
  to_date?: string;
}

export interface AppDefinition {
  id: number;
  slug: string;
  name: string;
  category: string | null;
  source: 'adguard' | 'dnsmon' | 'v2fly' | 'manual';
  icon_svg: string | null;
  enabled: boolean;
  domains: string[];
  domain_count: number;
  created_at: string;
  updated_at: string;
}

export interface AppDefinitionCreate {
  name: string;
  category?: string | null;
  domains: string[];
  enabled?: boolean;
}

export interface FeedStatus {
  manual_app_count: number;
  labeled_domain_count: number;
  last_refreshed_at: string | null;
}

// ============================================================================
// Sync Types
// ============================================================================

export interface SyncPreviewSource {
  source: { name: string; server_type?: string };
  targets: { name: string }[];
  teleporter?: {
    backup_size_bytes: number;
    includes?: string[];
  };
  config?: {
    keys?: Record<string, string[]>;
    excluded?: string[];
    summary?: Record<string, number | boolean>;
  };
  error?: string;
}

export interface SyncPreview {
  sources?: SyncPreviewSource[];
  source?: SyncPreviewSource['source'];
  targets?: SyncPreviewSource['targets'];
  teleporter?: SyncPreviewSource['teleporter'];
  config?: SyncPreviewSource['config'];
  error?: string;
  message?: string;
}

export interface SyncItemsSynced {
  _teleporter_size_bytes?: number;
  _config_sections?: string[];
  _config_changes?: Record<string, string[]>;
  _server_type?: string;
  _source_server_name?: string;
  _target_server_names?: string[];
  [key: string]: unknown;
}

export interface SyncHistoryEntry {
  id: number;
  source_server_id: number;
  target_server_ids: number[];
  started_at: string;
  completed_at: string | null;
  sync_type: string;
  status: string;
  items_synced: SyncItemsSynced | null;
  errors: string[];
}

export interface InsightSource {
  id: number;
  name: string;
  url: string;
  kind: string;
  category: string | null;
  format: string;
  license: string | null;
  enabled: boolean;
  has_api_key: boolean;
  requires_api_key: boolean;
  last_fetched_at: string | null;
  last_status: 'ok' | 'error' | null;
  last_error: string | null;
  domain_count: number | null;
  created_at: string;
  updated_at: string;
}

export interface IpExport {
  id: number;
  name: string;
  category: string;
  exclude: string[];
  prefix24: boolean;
  days: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface IpExportPreviewRequest {
  category: string;
  exclude: string[];
  prefix24: boolean;
  days: number;
}

export interface IpExportCreate extends IpExportPreviewRequest {
  name: string;
}

export type IpExportUpdate = Partial<IpExportCreate>;

export interface IpExportPreviewResult {
  entries: string[];
  count: number;
}

export interface IpExportOwnDomain {
  domain: string;
  lookups: number;
  excluded: boolean;
  via_cname: boolean;
}

export interface IpExportOtherDomain {
  domain: string;
  category: string | null;
  lookups: number;
}

export interface IpExportEntryDomains {
  entry: string;
  org: string | null;
  own: IpExportOwnDomain[];
  other: IpExportOtherDomain[];
  other_total: number;
}

export interface IpExportPreviewDomains {
  entries: IpExportEntryDomains[];
  truncated: boolean;
}

import { useState, useEffect } from 'react';
import { Select, type SelectOption } from '../components/Select';
import CountryPicker from '../components/CountryPicker';
import { alertRuleApi, geoipApi, insightSourceApi } from '../utils/api';
import type { AlertRule, AlertRuleCreate, GeoipCountry, GeoipStatus, MatchStatus } from '../types';

const MATCH_STATUS_OPTIONS: SelectOption<MatchStatus>[] = [
  { value: 'any', label: 'Any' },
  { value: 'blocked', label: 'Blocked only' },
  { value: 'allowed', label: 'Allowed only' },
];

// Credentials alone don't help: countries are stored only once a City database is loaded.
const countryConditionProblem = (status: GeoipStatus): string | null => {
  if (!status.configured) return "GeoIP isn't configured; this condition can't match.";
  if (status.city_build === null) return "The GeoIP City database isn't loaded; this condition can't match.";
  return null;
};

const splitCategories = (value?: string | null): string[] =>
  (value ?? '').split(',').map((c) => c.trim()).filter(Boolean);

const toggleCategory = (value: string | undefined, category: string): string => {
  const selected = splitCategories(value);
  const kept = selected.filter((c) => c.toLowerCase() !== category.toLowerCase());
  return (kept.length === selected.length ? [...selected, category] : kept).join(',');
};

const matchStatusLabel = (status: MatchStatus): string =>
  MATCH_STATUS_OPTIONS.find((o) => o.value === status)?.label ?? status;

const BADGE_COLORS = {
  blue: 'bg-blue-100 dark:bg-blue-900/30 text-blue-800 dark:text-blue-300',
  green: 'bg-green-100 dark:bg-green-900/30 text-green-800 dark:text-green-300',
  purple: 'bg-purple-100 dark:bg-purple-900/30 text-purple-800 dark:text-purple-300',
  red: 'bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300',
  emerald: 'bg-emerald-100 dark:bg-emerald-900/30 text-emerald-800 dark:text-emerald-300',
  amber: 'bg-amber-100 dark:bg-amber-900/30 text-amber-800 dark:text-amber-300',
} as const;

function Badge({ color, children }: { color: keyof typeof BADGE_COLORS; children: React.ReactNode }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${BADGE_COLORS[color]}`}>
      {children}
    </span>
  );
}

export default function AlertRules() {
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null);

  const [formData, setFormData] = useState<AlertRuleCreate>({
    name: '',
    description: '',
    domain_pattern: '',
    client_ip_pattern: '',
    client_hostname_pattern: '',
    exclude_domains: '',
    exclude_client_ips: '',
    cooldown_minutes: 5,
    match_status: 'any',
    match_threat: false,
    match_countries: '',
    match_categories: '',
    enabled: true,
  });

  useEffect(() => {
    loadRules();
  }, []);

  const [threatFeedReady, setThreatFeedReady] = useState(true);

  const loadThreatFeedState = async () => {
    try {
      const sources = await insightSourceApi.getAll();
      // Mirrors build_threat_matcher, which gates on `enabled` alone: a failed
      // refresh keeps the existing tier and a just-enabled source has no status
      // until its first refresh lands, so both still match.
      setThreatFeedReady(sources.some((s) => s.requires_api_key && s.enabled));
    } catch {
      // Non-blocking: a failed probe must not hide the rules themselves.
    }
  };

  const [countries, setCountries] = useState<GeoipCountry[]>([]);
  const [countryUnresolved, setCountryUnresolved] = useState(false);
  const [geoipWarning, setGeoipWarning] = useState<string | null>(null);

  const loadGeoipState = async () => {
    try {
      setGeoipWarning(countryConditionProblem(await geoipApi.get()));
    } catch (err) {
      // A failed probe says nothing about GeoIP, so it doesn't warn on a working install.
      console.error(err);
    }
    try {
      setCountries(await geoipApi.countries());
    } catch (err) {
      setError('Failed to load the country list');
      console.error(err);
    }
  };

  // null until loaded, so a failed fetch never marks every saved category as gone.
  const [knownCategories, setKnownCategories] = useState<string[] | null>(null);

  const loadCategories = async () => {
    try {
      setKnownCategories(await alertRuleApi.categories());
    } catch (err) {
      setError('Failed to load the category list');
      console.error(err);
    }
  };

  const loadRules = async () => {
    try {
      setLoading(true);
      const data = await alertRuleApi.getAll();
      setRules(data);
      await loadThreatFeedState();
      setError(null);
      await loadGeoipState();
      await loadCategories();
    } catch (err) {
      setError('Failed to load alert rules');
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    const errors: string[] = [];

    if (!formData.name || formData.name.trim().length === 0) {
      errors.push('Rule name is required');
    } else if (formData.name.length > 100) {
      errors.push('Rule name must be 100 characters or less');
    }

    if (formData.description && formData.description.length > 500) {
      errors.push('Description must be 500 characters or less');
    }

    if (formData.domain_pattern && formData.domain_pattern.length > 5000) {
      errors.push('Domain pattern must be 5000 characters or less');
    }

    if (formData.client_ip_pattern && formData.client_ip_pattern.length > 500) {
      errors.push('Client IP pattern must be 500 characters or less');
    }

    if (formData.client_hostname_pattern && formData.client_hostname_pattern.length > 500) {
      errors.push('Client hostname pattern must be 500 characters or less');
    }

    if (formData.exclude_domains && formData.exclude_domains.length > 5000) {
      errors.push('Exclude domains must be 5000 characters or less');
    }

    if (formData.exclude_client_ips && formData.exclude_client_ips.length > 5000) {
      errors.push('Exclude client IPs must be 5000 characters or less');
    }

    if (countryUnresolved) {
      errors.push('Finish or clear the country you typed');
    }

    const cooldown = formData.cooldown_minutes ?? 5;
    if (cooldown < 0 || cooldown > 10080) {
      errors.push('Cooldown must be between 0 and 10080 minutes (7 days)');
    }

    const hasPattern = Boolean(formData.domain_pattern || formData.match_categories
      || formData.client_ip_pattern || formData.client_hostname_pattern);
    const hasCountries = Boolean(formData.match_countries);
    const unscoped = !formData.match_threat && !hasPattern && !hasCountries;
    if (unscoped && formData.match_status === 'any') {
      errors.push('Specify at least one pattern (category, domain, IP, hostname, or country), or set Match Status to Blocked or Allowed');
    } else if (unscoped && cooldown === 0) {
      // A status-only rule matches on nearly every poll, so with no cooldown it alerts about once a minute.
      errors.push('A rule without patterns matches nearly every poll, so it needs a cooldown above 0');
    }

    if (errors.length > 0) {
      setError(errors.join('. '));
      return;
    }

    try {
      if (editingRule) {
        await alertRuleApi.update(editingRule.id, formData);
      } else {
        await alertRuleApi.create(formData);
      }
      await loadRules();
      handleCancel();
    } catch (err) {
      setError('Failed to save alert rule. Please check your input and try again.');
      console.error(err);
    }
  };

  const handleEdit = (rule: AlertRule) => {
    setEditingRule(rule);
    setFormData({
      name: rule.name,
      description: rule.description || '',
      domain_pattern: rule.domain_pattern || '',
      client_ip_pattern: rule.client_ip_pattern || '',
      client_hostname_pattern: rule.client_hostname_pattern || '',
      exclude_domains: rule.exclude_domains || '',
      exclude_client_ips: rule.exclude_client_ips || '',
      cooldown_minutes: rule.cooldown_minutes,
      match_status: rule.match_status,
      match_threat: rule.match_threat ?? false,
      match_countries: rule.match_countries || '',
      match_categories: rule.match_categories || '',
      enabled: rule.enabled,
    });
    setShowForm(true);
  };

  const handleDelete = async (id: number) => {
    if (!confirm('Are you sure you want to delete this alert rule?')) return;

    try {
      await alertRuleApi.delete(id);
      await loadRules();
    } catch (err) {
      setError('Failed to delete alert rule');
      console.error(err);
    }
  };

  const handleCancel = () => {
    setShowForm(false);
    setEditingRule(null);
    setFormData({
      name: '',
      description: '',
      domain_pattern: '',
      client_ip_pattern: '',
      client_hostname_pattern: '',
      exclude_domains: '',
      exclude_client_ips: '',
      cooldown_minutes: 5,
      match_status: 'any',
      match_threat: false,
      match_countries: '',
      match_categories: '',
      enabled: true,
    });
  };

  const selectedCategories = splitCategories(formData.match_categories);
  const knownLower = new Set((knownCategories ?? []).map((c) => c.toLowerCase()));
  const staleCategories = knownCategories === null
    ? []
    : selectedCategories.filter((c) => !knownLower.has(c.toLowerCase()));
  // Without the list, saved names still show so the condition can be seen and removed.
  const unlistedCategories = knownCategories === null ? selectedCategories : staleCategories;

  if (loading && !showForm) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-gray-500 dark:text-gray-400">Loading...</div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white">Alert Rules</h1>
        {!showForm && (
          <button
            onClick={() => setShowForm(true)}
            className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-blue-600 hover:bg-blue-700"
          >
            Create Rule
          </button>
        )}
      </div>

      {error && (
        <div className="bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800/50 text-red-700 dark:text-red-300 px-4 py-3 rounded">
          {error}
        </div>
      )}

      {showForm && (
        <div className="bg-white dark:bg-gray-800 shadow rounded-lg p-6">
          <h2 className="text-lg font-medium text-gray-900 dark:text-white mb-4">
            {editingRule ? 'Edit Alert Rule' : 'Create Alert Rule'}
          </h2>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="name" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                Rule Name *
              </label>
              <input
                type="text"
                id="name"
                required
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              />
            </div>

            <div>
              <label htmlFor="description" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                Description
              </label>
              <textarea
                id="description"
                rows={2}
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              />
            </div>

            <div>
              <span className="block text-sm font-medium text-gray-700 dark:text-gray-300">Categories</span>
              <div className="mt-1 flex flex-wrap gap-2">
                {(knownCategories ?? []).map((category) => {
                  const selected = selectedCategories.some((c) => c.toLowerCase() === category.toLowerCase());
                  return (
                    <button
                      key={category}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => setFormData({ ...formData, match_categories: toggleCategory(formData.match_categories, category) })}
                      className={`px-2.5 py-1 rounded-full text-xs font-medium border ${selected
                        ? 'bg-blue-600 border-blue-600 text-white'
                        : 'bg-white dark:bg-gray-700 border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-200 hover:border-blue-500'}`}
                    >
                      {category}
                    </button>
                  );
                })}
                {unlistedCategories.map((category) => (
                  <button
                    key={category}
                    type="button"
                    aria-pressed
                    title="Click to remove"
                    onClick={() => setFormData({ ...formData, match_categories: toggleCategory(formData.match_categories, category) })}
                    className={`px-2.5 py-1 rounded-full text-xs font-medium border ${knownCategories === null
                      ? 'bg-blue-600 border-blue-600 text-white'
                      : 'bg-amber-100 dark:bg-amber-900/30 border-amber-400 text-amber-800 dark:text-amber-300'}`}
                  >
                    {category} ×
                  </button>
                ))}
              </div>
              <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                Fires when the domain is in one of these categories <strong>or</strong> matches a keyword. Exclude keywords still apply.
              </p>
              {staleCategories.length > 0 && (
                <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
                  {staleCategories.join(', ')}: No longer provided by any source.
                </p>
              )}
            </div>

            <div>
              <label htmlFor="domain_pattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                Alert Keywords
              </label>
              <input
                type="text"
                id="domain_pattern"
                placeholder="google, facebook, *.adult.*"
                value={formData.domain_pattern}
                onChange={(e) => setFormData({ ...formData, domain_pattern: e.target.value })}
                className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              />
              <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                Comma-separated, auto-wildcard (*google* for "google")
                {formData.domain_pattern && (
                  <span className={formData.domain_pattern.length > 5000 ? 'text-red-600 dark:text-red-400' : ''}>
                    {' '}({formData.domain_pattern.length}/5000)
                  </span>
                )}
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="client_ip_pattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                  Client IP Pattern
                </label>
                <input
                  type="text"
                  id="client_ip_pattern"
                  placeholder="192.168.1.*"
                  value={formData.client_ip_pattern}
                  onChange={(e) => setFormData({ ...formData, client_ip_pattern: e.target.value })}
                  className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
                />
              </div>

              <div>
                <label htmlFor="client_hostname_pattern" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                  Client Hostname Pattern
                </label>
                <input
                  type="text"
                  id="client_hostname_pattern"
                  placeholder="*laptop*"
                  value={formData.client_hostname_pattern}
                  onChange={(e) => setFormData({ ...formData, client_hostname_pattern: e.target.value })}
                  className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
                />
              </div>
            </div>

            <div>
              <label htmlFor="exclude_domains" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                Exclude Keywords
              </label>
              <input
                type="text"
                id="exclude_domains"
                placeholder="example.com, test.com"
                value={formData.exclude_domains}
                onChange={(e) => setFormData({ ...formData, exclude_domains: e.target.value })}
                className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              />
              <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                Comma-separated, substring matching
                {formData.exclude_domains && (
                  <span className={formData.exclude_domains.length > 5000 ? 'text-red-600 dark:text-red-400' : ''}>
                    {' '}({formData.exclude_domains.length}/5000)
                  </span>
                )}
              </p>
            </div>

            <div>
              <label htmlFor="exclude_client_ips" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                Exclude Client IPs
              </label>
              <input
                type="text"
                id="exclude_client_ips"
                placeholder="192.168.1.0/24, 10.0.0.5, 172.16.*"
                value={formData.exclude_client_ips}
                onChange={(e) => setFormData({ ...formData, exclude_client_ips: e.target.value })}
                className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              />
              <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                Comma-separated: exact IP, wildcard (172.16.*), or CIDR (10.0.0.0/8). Matching clients are never alerted.
                {formData.exclude_client_ips && (
                  <span className={formData.exclude_client_ips.length > 5000 ? 'text-red-600 dark:text-red-400' : ''}>
                    {' '}({formData.exclude_client_ips.length}/5000)
                  </span>
                )}
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Select
                label="Match Status"
                hint="Restrict this rule to blocked or allowed queries"
                value={formData.match_status}
                onChange={(v) => setFormData({ ...formData, match_status: v })}
                options={MATCH_STATUS_OPTIONS}
              />

              <div className="flex flex-col justify-center">
                <label className="flex items-center gap-2 text-sm font-medium text-gray-700 dark:text-gray-300">
                  <input
                    type="checkbox"
                    checked={formData.match_threat ?? false}
                    onChange={(e) => setFormData({ ...formData, match_threat: e.target.checked })}
                    className="rounded border-gray-300 dark:border-gray-600"
                  />
                  Malicious domains only
                </label>
                <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                  Fires on any query to a domain flagged by a threat feed. Needs no
                  pattern; combine with the fields above to narrow it further.
                </p>
                {!threatFeedReady && (
                  <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
                    No threat feed is active — a rule using this cannot match yet.
                    Enable one in Settings → Insight Sources.
                  </p>
                )}
              </div>

              <div className="sm:col-span-2">
                <CountryPicker
                  id="match_countries"
                  label="Resolved to countries"
                  value={formData.match_countries ?? ''}
                  countries={countries}
                  onChange={(v) => setFormData({ ...formData, match_countries: v })}
                  onUnresolvedChange={setCountryUnresolved}
                />
                <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                  Fires when an answer resolves to any chosen country.
                </p>
                {formData.match_countries && geoipWarning && (
                  <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">{geoipWarning}</p>
                )}
                {formData.match_countries && formData.match_status === 'blocked' && (
                  <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
                    Blocked queries rarely store answers, so this condition will rarely match.
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="cooldown_minutes" className="block text-sm font-medium text-gray-700 dark:text-gray-300">
                  Cooldown (minutes)
                </label>
                <input
                  type="number"
                  id="cooldown_minutes"
                  min="0"
                  value={formData.cooldown_minutes}
                  onChange={(e) => setFormData({ ...formData, cooldown_minutes: parseInt(e.target.value, 10) || 0 })}
                  className="mt-1 block w-full rounded-md border-gray-300 dark:border-gray-600 dark:bg-gray-700 dark:text-white shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
                />
              </div>
            </div>

            <div className="flex items-center">
              <input
                type="checkbox"
                id="enabled"
                checked={formData.enabled}
                onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
              />
              <label htmlFor="enabled" className="ml-2 block text-sm text-gray-900 dark:text-gray-300">
                Enabled
              </label>
            </div>

            <div className="flex space-x-3 pt-4">
              <button
                type="submit"
                className="inline-flex justify-center rounded-md border border-transparent bg-blue-600 py-2 px-4 text-sm font-medium text-white shadow-sm hover:bg-blue-700"
              >
                {editingRule ? 'Update Rule' : 'Create Rule'}
              </button>
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex justify-center rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 py-2 px-4 text-sm font-medium text-gray-700 dark:text-gray-300 shadow-sm hover:bg-gray-50 dark:hover:bg-gray-600"
              >
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      {!showForm && rules.length > 0 && (
        <div className="bg-white dark:bg-gray-800 shadow overflow-hidden sm:rounded-md">
          <ul className="divide-y divide-gray-200 dark:divide-gray-700">
            {rules.map((rule) => (
              <li key={rule.id}>
                <div className="px-4 py-4 sm:px-6 hover:bg-gray-50 dark:hover:bg-gray-700">
                  <div className="flex items-center justify-between">
                    <div className="flex-1">
                      <div className="flex items-center">
                        <p className="text-lg font-medium text-blue-600 dark:text-blue-400 truncate">{rule.name}</p>
                        {!rule.enabled && (
                          <span className="ml-2 px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-300">
                            Disabled
                          </span>
                        )}
                      </div>
                      {rule.description && (
                        <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">{rule.description}</p>
                      )}
                      <div className="mt-2 flex flex-wrap gap-2 text-sm text-gray-500 dark:text-gray-400">
                        {rule.domain_pattern && <Badge color="blue">Domain: {rule.domain_pattern}</Badge>}
                        {rule.client_ip_pattern && <Badge color="green">IP: {rule.client_ip_pattern}</Badge>}
                        {rule.exclude_client_ips && <Badge color="purple">Exclude IP: {rule.exclude_client_ips}</Badge>}
                        {rule.client_hostname_pattern && <Badge color="purple">Hostname: {rule.client_hostname_pattern}</Badge>}
                        {rule.match_status !== 'any' && (
                          <Badge color={rule.match_status === 'blocked' ? 'red' : 'emerald'}>
                            {matchStatusLabel(rule.match_status)}
                          </Badge>
                        )}
                        {rule.match_categories && <Badge color="purple">Categories: {rule.match_categories}</Badge>}
                        {rule.match_countries && <Badge color="amber">Countries: {rule.match_countries}</Badge>}
                        {rule.match_countries && geoipWarning && <Badge color="amber">GeoIP not available</Badge>}
                        {rule.match_threat && <Badge color="red">Malicious only</Badge>}
                        {rule.match_threat && !threatFeedReady && (
                          <Badge color="amber">No threat feed active</Badge>
                        )}
                      </div>
                      <div className="mt-2 text-xs text-gray-500 dark:text-gray-400">
                        Cooldown: {rule.cooldown_minutes} min
                      </div>
                    </div>
                    <div className="ml-4 flex space-x-2">
                      <button
                        onClick={() => handleEdit(rule)}
                        className="inline-flex items-center px-3 py-1.5 border border-gray-300 dark:border-gray-600 shadow-sm text-xs font-medium rounded text-gray-700 dark:text-gray-300 bg-white dark:bg-gray-700 hover:bg-gray-50 dark:hover:bg-gray-600"
                      >
                        Edit
                      </button>
                      <button
                        onClick={() => handleDelete(rule.id)}
                        className="inline-flex items-center px-3 py-1.5 border border-transparent shadow-sm text-xs font-medium rounded text-white bg-red-600 hover:bg-red-700"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {!showForm && rules.length === 0 && !loading && (
        <div className="text-center py-12">
          <p className="text-gray-500 dark:text-gray-400">No alert rules yet. Create one to get started.</p>
        </div>
      )}
    </div>
  );
}

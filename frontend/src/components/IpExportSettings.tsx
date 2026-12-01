import { useState, useEffect, useRef } from 'react';
import { classifyApi, ipExportApi } from '../utils/api';
import { getErrorMessage } from '../utils/errors';
import { copyToClipboard } from '../utils/clipboard';
import IpExportPreviewList from './IpExportPreviewList';
import ClassifyDomainModal from './ClassifyDomainModal';
import type { IpExport, IpExportCreate, IpExportPreviewDomains, IpExportPreviewResult, PiholeServer } from '../types';

interface Props {
  servers: PiholeServer[];
  isAdmin: boolean;
  onError: (error: string | null) => void;
  onSuccess: (message: string) => void;
}

interface FormState {
  name: string;
  category: string;
  excludeText: string;
  prefix24: boolean;
  days: number;
}

const PREVIEW_DEBOUNCE_MS = 400;
const COPIED_FEEDBACK_MS = 2000;
const LABEL_POLL_MS = 1000;
const LABEL_POLL_LIMIT = 15;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const DEFAULT_DAYS = 30;

const parseExclude = (text: string): string[] => {
  const keywords = text.split(',').map((k) => k.trim().toLowerCase()).filter(Boolean);
  return Array.from(new Set(keywords));
};

const toPayload = (form: FormState): IpExportCreate => ({
  name: form.name.trim().toLowerCase(),
  category: form.category,
  exclude: parseExclude(form.excludeText),
  prefix24: form.prefix24,
  days: form.days,
});

const fromExport = (exp: IpExport): FormState => ({
  name: exp.name,
  category: exp.category,
  excludeText: exp.exclude.join(', '),
  prefix24: exp.prefix24,
  days: exp.days,
});

const differsFromSaved = (form: FormState, saved: IpExport): boolean =>
  JSON.stringify(toPayload(form)) !== JSON.stringify(toPayload(fromExport(saved)));

const MIN_DAYS = 1;
const MAX_DAYS = 90;
const daysInRange = (days: number): boolean => Number.isInteger(days) && days >= MIN_DAYS && days <= MAX_DAYS;

const exportUrl = (name: string): string =>
  `${window.location.origin}/api/export/ips/${encodeURIComponent(name)}`;

export default function IpExportSettings({ servers, isAdmin, onError, onSuccess }: Props) {
  const [exports, setExports] = useState<IpExport[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [editing, setEditing] = useState<IpExport | 'new' | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [preview, setPreview] = useState<IpExportPreviewResult | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewDomains, setPreviewDomains] = useState<IpExportPreviewDomains | null>(null);
  const [checkingDomains, setCheckingDomains] = useState(false);
  const previewRequestRef = useRef(0);
  const [refreshTick, setRefreshTick] = useState(0);
  const [classifyTarget, setClassifyTarget] = useState<string | null>(null);
  const [relabelling, setRelabelling] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const enabledServers = servers.filter((s) => s.enabled);
  const contributing = enabledServers.filter((s) => s.server_type !== 'pihole');
  const notContributing = enabledServers.filter((s) => s.server_type === 'pihole');
  const canPreview = contributing.length > 0;

  useEffect(() => {
    loadAll();
    return () => {
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const previewRequest = form && form.category && canPreview && daysInRange(form.days)
    ? (({ name: _name, ...request }) => request)(toPayload(form))
    : null;
  // Keyed on the request rather than the form, so typing the export name doesn't re-run the lookups.
  const previewKey = previewRequest ? JSON.stringify(previewRequest) : null;

  useEffect(() => {
    const requestId = ++previewRequestRef.current;
    setPreviewDomains(null);
    setCheckingDomains(false);
    if (!previewRequest) {
      setPreview(null);
      setPreviewLoading(false);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        setPreviewLoading(true);
        const result = await ipExportApi.preview(previewRequest);
        if (requestId !== previewRequestRef.current) return;
        setPreview(result);
        onError(null);
      } catch (err: unknown) {
        if (requestId === previewRequestRef.current) onError(getErrorMessage(err, 'Failed to load preview'));
        return;
      } finally {
        if (requestId === previewRequestRef.current) setPreviewLoading(false);
      }
      try {
        setCheckingDomains(true);
        const domains = await ipExportApi.previewDomains(previewRequest);
        if (requestId === previewRequestRef.current) setPreviewDomains(domains);
      } catch (err: unknown) {
        if (requestId === previewRequestRef.current) onError(getErrorMessage(err, 'Could not check shared ranges'));
      } finally {
        if (requestId === previewRequestRef.current) setCheckingDomains(false);
      }
    }, PREVIEW_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [previewKey, refreshTick]);

  const loadAll = async () => {
    try {
      setLoading(true);
      const [loadedExports, loadedCategories] = await Promise.all([ipExportApi.getAll(), ipExportApi.categories()]);
      setExports(loadedExports);
      setCategories(loadedCategories);
      onError(null);
    } catch (err: unknown) {
      onError(getErrorMessage(err, 'Failed to load firewall exports'));
    } finally {
      setLoading(false);
    }
  };

  const openExport = (target: IpExport | 'new') => {
    setEditing(target);
    setForm(target === 'new'
      ? { name: '', category: categories[0] ?? '', excludeText: '', prefix24: false, days: DEFAULT_DAYS }
      : fromExport(target));
  };

  const closeForm = () => {
    previewRequestRef.current += 1;
    setEditing(null);
    setForm(null);
    setPreview(null);
    setPreviewDomains(null);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form || !editing) return;
    try {
      setSaving(true);
      onError(null);
      const payload = toPayload(form);
      const saved = editing === 'new'
        ? await ipExportApi.create(payload)
        : await ipExportApi.update(editing.id, payload);
      setExports(await ipExportApi.getAll());
      setEditing(saved);
      setForm(fromExport(saved));
      onSuccess(editing === 'new' ? `Export "${saved.name}" created` : `Export "${saved.name}" saved`);
    } catch (err: unknown) {
      onError(getErrorMessage(err, 'Failed to save export'));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (exp: IpExport) => {
    if (!window.confirm(`Delete export "${exp.name}"? A firewall alias using its URL will stop updating.`)) return;
    try {
      onError(null);
      await ipExportApi.remove(exp.id);
      if (editing !== 'new' && editing?.id === exp.id) closeForm();
      setExports(await ipExportApi.getAll());
      onSuccess(`Export "${exp.name}" deleted`);
    } catch (err: unknown) {
      onError(getErrorMessage(err, 'Failed to delete export'));
    }
  };

  const handleCopy = async (url: string) => {
    try {
      await copyToClipboard(url);
      setCopied(true);
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = setTimeout(() => setCopied(false), COPIED_FEEDBACK_MS);
    } catch (err: unknown) {
      onError(getErrorMessage(err, 'Failed to copy URL'));
    }
  };

  const excludeDomain = (domain: string) => {
    setForm((prev) => {
      if (!prev) return prev;
      return { ...prev, excludeText: parseExclude(`${prev.excludeText},${domain}`).join(', ') };
    });
  };

  // Classifying rebuilds domain_labels in the background, so wait for the new label before refreshing,
  // or the preview would show the domain where it was.
  const handleClassified = async (domain: string) => {
    const wanted = form?.category.toLowerCase();
    setRelabelling(domain);
    try {
      for (let attempt = 0; attempt < LABEL_POLL_LIMIT; attempt++) {
        await sleep(LABEL_POLL_MS);
        const label = await classifyApi.label(domain);
        if (label.category?.toLowerCase() === wanted) break;
      }
    } catch (err: unknown) {
      onError(getErrorMessage(err, 'Could not check the new label'));
    } finally {
      setRelabelling(null);
      setRefreshTick((tick) => tick + 1);
    }
  };

  const updateForm = (patch: Partial<FormState>) => {
    setForm((prev) => (prev ? { ...prev, ...patch } : prev));
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-12">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  const inputClass = 'w-full px-3 py-2 text-sm rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 text-gray-900 dark:text-white';
  const labelClass = 'block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1';
  const buttonClass = 'px-3 py-1 text-sm bg-blue-600 hover:bg-blue-700 disabled:bg-gray-400 text-white rounded-md font-medium';
  const savedExport = editing && editing !== 'new' ? editing : null;
  const renaming = savedExport !== null && form !== null && toPayload(form).name !== savedExport.name;
  const unsaved = form !== null && (savedExport === null || differsFromSaved(form, savedExport));

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h2 className="text-lg font-medium text-gray-900 dark:text-white mb-1">Firewall Export</h2>
        <p className="text-sm text-gray-600 dark:text-gray-400">
          Publish the answer IPs of one category as a plain-text list that a firewall alias can fetch, such as an
          OPNsense "URL Table (IPs)" or pfSense "URL Table" alias. The firewall fetches the list by the export's name;
          everything else is configured here.
        </p>
      </div>

      <div className="rounded-md border border-blue-200 dark:border-blue-800 bg-blue-50 dark:bg-blue-900/20 px-4 py-3 text-sm text-blue-900 dark:text-blue-200">
        <p>Only AdGuard Home and Technitium servers record the IPs a lookup resolved to. Pi-hole does not.</p>
        <p className="mt-1">
          <span className="font-medium">Contributing:</span>{' '}
          {contributing.length ? contributing.map((s) => s.name).join(', ') : 'none'}
        </p>
        {notContributing.length > 0 && (
          <p className="mt-1">
            <span className="font-medium">Not contributing (Pi-hole):</span>{' '}
            {notContributing.map((s) => s.name).join(', ')}
          </p>
        )}
      </div>

      <div>
        <div className="flex items-center justify-between mb-2">
          <h3 className="text-sm font-medium text-gray-900 dark:text-white">Exports</h3>
          {isAdmin && (
            <button type="button" onClick={() => openExport('new')} className={buttonClass}
              disabled={categories.length === 0 || saving}>
              + New export
            </button>
          )}
        </div>
        {exports.length === 0 ? (
          <p className="text-sm text-gray-500 dark:text-gray-400">No exports yet.</p>
        ) : (
          <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700 text-sm">
            <thead>
              <tr className="text-left text-gray-500 dark:text-gray-400">
                <th className="py-2 pr-4 font-medium">Name</th>
                <th className="py-2 pr-4 font-medium">Category</th>
                <th className="py-2 pr-4 font-medium">Rounding</th>
                <th className="py-2 pr-4 font-medium">Days</th>
                <th className="py-2 pr-4 font-medium">Exclusions</th>
                <th className="py-2"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700 text-gray-900 dark:text-white">
              {exports.map((exp) => (
                <tr key={exp.id}>
                  <td className="py-2 pr-4 font-mono">{exp.name}</td>
                  <td className="py-2 pr-4">{exp.category}</td>
                  <td className="py-2 pr-4">{exp.prefix24 ? '/24' : 'Exact'}</td>
                  <td className="py-2 pr-4">{exp.days}</td>
                  <td className="py-2 pr-4">{exp.exclude.length}</td>
                  <td className="py-2 text-right whitespace-nowrap">
                    <button type="button" onClick={() => openExport(exp)} disabled={saving}
                      className="px-2 py-1 text-blue-600 dark:text-blue-400 hover:underline">
                      {isAdmin ? 'Edit' : 'View'}
                    </button>
                    {isAdmin && (
                      <button type="button" onClick={() => handleDelete(exp)} disabled={saving}
                        className="px-2 py-1 text-red-600 dark:text-red-400 hover:underline">
                        Delete
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {form && (
        <form onSubmit={handleSave} className="space-y-4 border-t border-gray-200 dark:border-gray-700 pt-4">
          <h3 className="text-sm font-medium text-gray-900 dark:text-white">
            {savedExport ? `${isAdmin ? 'Edit' : 'View'}: ${savedExport.name}` : 'New export'}
          </h3>

          <fieldset disabled={saving} className="space-y-4">

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="ip-export-name" className={labelClass}>Name</label>
              <input id="ip-export-name" className={inputClass} value={form.name} disabled={!isAdmin}
                onChange={(e) => updateForm({ name: e.target.value })} placeholder="streaming-list" />
              <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                Lowercase letters, digits and hyphens. It is the last part of the firewall URL.
              </p>
              {renaming && (
                <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">Renaming changes the firewall URL.</p>
              )}
            </div>
            <div>
              <label htmlFor="ip-export-category" className={labelClass}>Category</label>
              <select id="ip-export-category" className={inputClass} value={form.category}
                onChange={(e) => updateForm({ category: e.target.value })}>
                {!categories.includes(form.category) && <option value={form.category}>{form.category}</option>}
                {categories.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="ip-export-exclude" className={labelClass}>Exclude domains containing</label>
            <input id="ip-export-exclude" className={inputClass} value={form.excludeText}
              onChange={(e) => updateForm({ excludeText: e.target.value })} placeholder="cdn, static, thumb" />
            <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
              Comma-separated keywords. An IP stays if any other domain in the category also resolved to it.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
              <input type="checkbox" checked={form.prefix24}
                onChange={(e) => updateForm({ prefix24: e.target.checked })} />
              Round IPv4 addresses to /24
            </label>
            <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
              Days
              <input type="number" min={MIN_DAYS} max={MAX_DAYS} value={form.days}
                onChange={(e) => updateForm({ days: Number(e.target.value) })}
                className="w-20 px-2 py-1 text-sm rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 text-gray-900 dark:text-white" />
            </label>
            {!daysInRange(form.days) && (
              <span className="text-xs text-amber-700 dark:text-amber-400">Days must be {MIN_DAYS}–{MAX_DAYS}.</span>
            )}
          </div>

          <div className="flex gap-2">
            {isAdmin && (
              <button type="submit" className={buttonClass} disabled={saving || !form.name.trim() || !form.category}>
                {saving ? 'Saving…' : 'Save'}
              </button>
            )}
            <button type="button" onClick={closeForm}
              className="px-3 py-1 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-md">
              Close
            </button>
          </div>
          </fieldset>

          {savedExport && (
            <div className="rounded-md bg-gray-50 dark:bg-gray-900/40 px-4 py-3 text-sm space-y-2">
              <p className="font-medium text-gray-900 dark:text-white">Firewall URL</p>
              <div className="flex items-center gap-2">
                <code className="flex-1 break-all text-gray-800 dark:text-gray-200">{exportUrl(savedExport.name)}</code>
                <button type="button" onClick={() => handleCopy(exportUrl(savedExport.name))} aria-live="polite"
                  className={copied
                    ? 'px-3 py-1 text-sm rounded-md font-medium text-white bg-green-600 motion-safe:transition-colors'
                    : `${buttonClass} motion-safe:transition-colors`}>
                  {copied ? '✓ Copied' : 'Copy'}
                </button>
              </div>
              <p className="text-xs text-gray-600 dark:text-gray-400">
                In OPNsense, create an alias of type "URL Table (IPs)" with this URL. Set Authorization to Bearer
                and use a read-only key from Settings → API Keys. If a fetch fails, the firewall keeps its previous
                list.
              </p>
            </div>
          )}

          <div>
            {canPreview ? (
              <>
                <p className="text-sm font-medium text-gray-900 dark:text-white mb-1">
                  Preview{!preview && ': …'}
                  {previewLoading && <span className="ml-2 text-xs text-gray-500 dark:text-gray-400">updating…</span>}
                  {unsaved && preview && (
                    <span className="ml-2 text-xs font-normal text-amber-700 dark:text-amber-400">
                      {savedExport ? '(unsaved changes; the firewall still gets the saved list)' : '(not saved yet)'}
                    </span>
                  )}
                </p>
                {preview && (
                  <IpExportPreviewList entries={preview.entries} domains={previewDomains}
                    checking={checkingDomains || relabelling !== null}
                    category={form.category} onExclude={excludeDomain}
                    onClassify={isAdmin ? setClassifyTarget : undefined} />
                )}
                <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">Private and local addresses are never exported.</p>
              </>
            ) : (
              <p className="text-sm text-amber-700 dark:text-amber-400">
                None of your DNS servers record answer IPs. This export needs AdGuard Home or Technitium.
              </p>
            )}
          </div>
        </form>
      )}
      {classifyTarget && form && (
        <ClassifyDomainModal
          domain={classifyTarget}
          initialCategory={form.category}
          onClose={() => setClassifyTarget(null)}
          onClassified={() => handleClassified(classifyTarget)}
        />
      )}
    </div>
  );
}

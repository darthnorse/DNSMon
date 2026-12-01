import { useState } from 'react';
import type { IpExportEntryDomains, IpExportPreviewDomains } from '../types';

interface Props {
  entries: string[];
  domains: IpExportPreviewDomains | null;
  checking: boolean;
  category: string;
  onExclude: (domain: string) => void;
  onClassify?: (domain: string) => void;
}

type SortOrder = 'shared' | 'ip';

type EntryStatus = 'shared' | 'exact' | 'own' | 'unchecked';

const statusOf = (entry: string, info: IpExportEntryDomains | undefined): EntryStatus => {
  if (!info) return 'unchecked';
  if (info.other_total > 0) return 'shared';
  return entry.includes('/') ? 'own' : 'exact';
};

const MARK: Record<EntryStatus, string> = { shared: '⚠', own: '✓', exact: '', unchecked: '' };

export default function IpExportPreviewList({ entries, domains, checking, category, onExclude, onClassify }: Props) {
  const [sortOrder, setSortOrder] = useState<SortOrder>('shared');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const byEntry = new Map((domains?.entries ?? []).map((info) => [info.entry, info]));
  const status = new Map(entries.map((entry) => [entry, statusOf(entry, byEntry.get(entry))]));
  const sharedCount = entries.filter((entry) => status.get(entry) === 'shared').length;
  const ordered = sortOrder === 'shared'
    ? [...entries].sort((a, b) => Number(status.get(b) === 'shared') - Number(status.get(a) === 'shared'))
    : entries;
  const noShared = domains?.truncated
    ? ` · none shared in the first ${domains.entries.length} checked`
    : ' · no shared ranges';

  const toggle = (entry: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(entry)) next.delete(entry);
      else next.add(entry);
      return next;
    });
  };

  const badge = (entryStatus: EntryStatus, info: IpExportEntryDomains | undefined) => {
    if (!info) return null;
    if (entryStatus === 'shared') {
      return (
        <span className="text-xs px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300 whitespace-nowrap">
          shared · {info.other_total} other {info.other_total === 1 ? 'domain' : 'domains'}
        </span>
      );
    }
    if (entryStatus === 'exact') {
      return <span className="text-xs text-gray-500 dark:text-gray-400 whitespace-nowrap">exact IP</span>;
    }
    return (
      <span className="text-xs px-2 py-0.5 rounded-full bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300 whitespace-nowrap">
        only {category} domains
      </span>
    );
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium text-gray-900 dark:text-white">
          {entries.length} {entries.length === 1 ? 'entry' : 'entries'}
          {domains && (sharedCount > 0
            ? <span className="text-amber-700 dark:text-amber-400"> · {sharedCount} shared with other sites</span>
            : <span className="text-green-700 dark:text-green-400">{noShared}</span>)}
          {checking && <span className="ml-2 text-xs font-normal text-gray-500 dark:text-gray-400">checking shared ranges…</span>}
        </p>
        <label className="flex items-center gap-2 text-xs text-gray-600 dark:text-gray-400">
          Order
          <select value={sortOrder} onChange={(e) => setSortOrder(e.target.value as SortOrder)}
            className="px-2 py-1 text-xs rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-700 text-gray-900 dark:text-white">
            <option value="shared">Shared first</option>
            <option value="ip">IP order (what the firewall gets)</option>
          </select>
        </label>
      </div>

      <div className="max-h-[32rem] overflow-auto rounded-md border border-gray-200 dark:border-gray-700 divide-y divide-gray-200 dark:divide-gray-700">
        {ordered.length === 0 && (
          <p className="px-3 py-2 text-sm text-gray-500 dark:text-gray-400">No IPs in this window.</p>
        )}
        {ordered.map((entry) => {
          const info = byEntry.get(entry);
          const open = expanded.has(entry);
          const entryStatus = status.get(entry) ?? 'unchecked';
          return (
            <div key={entry}>
              <button type="button" onClick={() => toggle(entry)} disabled={!info} aria-expanded={open}
                className="w-full grid grid-cols-[1.25rem_minmax(0,1fr)_auto_0.75rem] sm:grid-cols-[1.25rem_minmax(0,11rem)_minmax(0,1fr)_auto_0.75rem] items-center gap-2 px-3 py-2 text-left text-sm hover:bg-gray-50 dark:hover:bg-gray-700/40 disabled:cursor-default disabled:hover:bg-transparent">
                <span aria-hidden="true" className={entryStatus === 'shared' ? 'text-amber-600 dark:text-amber-400' : 'text-green-600 dark:text-green-400'}>
                  {MARK[entryStatus]}
                </span>
                <span className="font-mono text-xs text-gray-900 dark:text-gray-100 break-all">{entry}</span>
                <span className="hidden sm:block text-xs text-gray-500 dark:text-gray-400 truncate">{info?.org ?? ''}</span>
                {badge(entryStatus, info) ?? <span />}
                <span aria-hidden="true" className="text-[10px] text-gray-400">{info ? (open ? '▼' : '▶') : ''}</span>
              </button>
              {open && info && (
                <div className="px-3 sm:pl-10 pb-3 pt-1 bg-gray-50 dark:bg-gray-900/40 text-sm space-y-1">
                  <p className="pt-1 text-[11px] font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">{category} (this export)</p>
                  {info.own.map((d) => (
                    <div key={d.domain} className="grid grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[minmax(0,1fr)_6rem_5rem] items-center gap-2">
                      <span className={`font-mono text-xs truncate ${d.excluded ? 'line-through text-gray-400' : 'text-gray-800 dark:text-gray-200'}`} title={d.domain}>{d.domain}</span>
                      <span className="hidden sm:block text-xs text-right text-gray-500 dark:text-gray-400 tabular-nums">{d.lookups} lookups</span>
                      {d.via_cname || d.excluded
                        ? <span className="justify-self-end text-xs text-gray-500 dark:text-gray-400">{d.via_cname ? 'via CNAME' : 'excluded'}</span>
                        : (
                          <button type="button" onClick={() => onExclude(d.domain)}
                            className="justify-self-end px-2 py-0.5 text-xs rounded border border-blue-600 text-blue-600 dark:border-blue-400 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-900/30">
                            Exclude
                          </button>
                        )}
                    </div>
                  ))}
                  <p className="pt-2 text-[11px] font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">Other domains in this range</p>
                  {info.other.length === 0 && (
                    <p className="text-xs text-gray-500 dark:text-gray-400">None seen in this window.</p>
                  )}
                  {info.other.map((d) => (
                    <div key={d.domain} className="grid grid-cols-[minmax(0,1fr)_auto_auto] sm:grid-cols-[minmax(0,1fr)_6rem_8rem_5rem] items-center gap-2">
                      <span className="font-mono text-xs truncate text-gray-800 dark:text-gray-200" title={d.domain}>{d.domain}</span>
                      <span className="hidden sm:block text-xs text-right text-gray-500 dark:text-gray-400 tabular-nums">{d.lookups} lookups</span>
                      <span className="justify-self-end text-xs text-gray-500 dark:text-gray-400 truncate">{d.category ?? 'Uncategorized'}</span>
                      {onClassify ? (
                        <button type="button" onClick={() => onClassify(d.domain)}
                          className="justify-self-end px-2 py-0.5 text-xs rounded border border-gray-400 text-gray-700 dark:border-gray-500 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700">
                          Classify
                        </button>
                      ) : <span />}
                    </div>
                  ))}
                  {info.other_total > info.other.length && (
                    <p className="text-xs text-gray-500 dark:text-gray-400">and {info.other_total - info.other.length} more</p>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {domains?.truncated && (
        <p className="text-xs text-gray-500 dark:text-gray-400">
          Checked the first {domains.entries.length} entries for shared ranges; the rest weren't checked.
        </p>
      )}
    </div>
  );
}

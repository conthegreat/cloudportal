import { safeHttpUrl, toPlainText } from '../lib/text.js';

export const NVD_CVE_FEED = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
const PAGE_SIZE = 200;
const MAX_PAGES = 3;
const MAX_RANGE_DAYS = 120;
const SEVERITY_KEYS = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'];
const SEVERITY = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  informational: 'informational',
  information: 'informational'
};

// NVD timestamps have no timezone. They are UTC. Without a Z, JavaScript would read them as local time.
export function parseNvdTimestamp(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  const zoned = /(?:Z|[+-]\d{2}:\d{2})$/.test(text) ? text : `${text}Z`;
  const parsed = Date.parse(zoned);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

export function formatNvdQueryTime(date) {
  return new Date(date).toISOString().replace('Z', '');
}

export function nvdPublishedWindow(now, retentionDays) {
  const requested = Number.isFinite(retentionDays) && retentionDays > 0 ? retentionDays : 30;
  const days = Math.min(MAX_RANGE_DAYS, requested);
  const end = new Date(now.getTime());
  const start = new Date(end.getTime() - days * 864e5);
  return { start, end };
}

export function nvdQueryUrl({
  feedUrl = NVD_CVE_FEED,
  keyword,
  start,
  end,
  startIndex = 0,
  resultsPerPage = PAGE_SIZE
} = {}) {
  const url = new URL(feedUrl);
  url.searchParams.set('keywordSearch', keyword);
  url.searchParams.set('resultsPerPage', String(resultsPerPage));
  url.searchParams.set('startIndex', String(startIndex));
  url.searchParams.set('pubStartDate', formatNvdQueryTime(start));
  url.searchParams.set('pubEndDate', formatNvdQueryTime(end));
  return url.href;
}

function severityOf(cve) {
  const metrics = cve?.metrics || {};
  for (const key of SEVERITY_KEYS) {
    const list = Array.isArray(metrics[key]) ? metrics[key] : [];
    if (!list.length) continue;
    const chosen = list.find((item) => item?.type === 'Primary') || list[0];
    const raw = chosen?.cvssData?.baseSeverity || chosen?.baseSeverity;
    const mapped = SEVERITY[String(raw || '').trim().toLowerCase()];
    if (mapped) return mapped;
  }
  return 'unrated';
}

function englishDescription(cve) {
  const list = Array.isArray(cve?.descriptions) ? cve.descriptions : [];
  const english = list.find((item) => item?.lang === 'en') || list[0];
  return toPlainText(String(english?.value || ''));
}

function collectCpes(node, found) {
  if (!node || typeof node !== 'object') return;
  const matches = node.cpeMatch || node.cpe_match || [];
  for (const match of matches) {
    const criteria = match?.criteria || match?.cpe23Uri || match?.cpeName;
    if (criteria) found.push(String(criteria));
  }
  for (const child of node.children || []) collectCpes(child, found);
  for (const nested of node.nodes || []) collectCpes(nested, found);
}

function cpeText(cve) {
  const found = [];
  for (const config of cve?.configurations || []) collectCpes(config, found);
  return found.join(' ');
}

function vendorUrl(cve, cveId) {
  const refs = Array.isArray(cve?.references) ? cve.references : [];
  for (const ref of refs) {
    const tags = Array.isArray(ref?.tags) ? ref.tags : [];
    const advisory = tags.some((tag) => String(tag).toLowerCase() === 'vendor advisory');
    if (!advisory) continue;
    const url = safeHttpUrl(ref?.url);
    if (url) return url;
  }
  return `https://nvd.nist.gov/vuln/detail/${cveId}`;
}

export function classifyNvdCve(entry, { source, accept, urlFor } = {}) {
  const cve = entry?.cve || entry;
  const cveId = String(cve?.id || '').trim().toUpperCase();
  if (!CVE_ID.test(cveId) || !source) return null;
  const publishedAt = parseNvdTimestamp(cve?.published);
  if (!publishedAt) return null;
  const description = englishDescription(cve);
  const cpes = cpeText(cve);
  if (typeof accept === 'function' && !accept({ description, cpes, cveId })) return null;
  const preferred = typeof urlFor === 'function' ? safeHttpUrl(urlFor(cve, cveId)) : '';
  return {
    id: `${source}:${cveId}`,
    source,
    title: cveId,
    url: preferred || vendorUrl(cve, cveId),
    cves: [cveId],
    severity: severityOf(cve),
    publishedAt,
    summary: description.slice(0, 180)
  };
}

export function selectNvdAdvisories(entries, options) {
  return (Array.isArray(entries) ? entries : [])
    .map((entry) => classifyNvdCve(entry, options))
    .filter(Boolean)
    .sort((left, right) => String(right.publishedAt).localeCompare(String(left.publishedAt)));
}

export function retainSourceAdvisories(incoming, previous, { source, now = new Date(), retentionDays = 30 } = {}) {
  const days = Number.isFinite(retentionDays) && retentionDays > 0 ? retentionDays : 30;
  const cutoff = now.getTime() - days * 864e5;
  const byId = new Map();
  for (const item of [...(previous || []), ...(incoming || [])]) {
    if (item?.source !== source || !item.id || !item.publishedAt) continue;
    const when = Date.parse(item.publishedAt);
    if (Number.isNaN(when) || when < cutoff) continue;
    byId.set(item.id, item);
  }
  return [...byId.values()].sort((left, right) => String(right.publishedAt).localeCompare(String(left.publishedAt)));
}

export async function retrieveNvdAdvisories({
  http,
  feedUrl = NVD_CVE_FEED,
  keyword,
  source,
  accept,
  urlFor,
  label,
  now = new Date(),
  retentionDays = 30
} = {}) {
  const { start, end } = nvdPublishedWindow(now, retentionDays);
  const vulnerabilities = [];
  let startIndex = 0;
  let total = Infinity;
  for (let page = 0; page < MAX_PAGES && startIndex < total; page += 1) {
    const url = nvdQueryUrl({ feedUrl, keyword, start, end, startIndex });
    const payload = await http.json(url, { label, timeoutMs: 30000 });
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !Array.isArray(payload.vulnerabilities)) {
      throw new Error(`${label} returned malformed JSON`);
    }
    vulnerabilities.push(...payload.vulnerabilities);
    const reported = Number(payload.totalResults);
    total = Number.isFinite(reported) ? reported : vulnerabilities.length;
    if (payload.vulnerabilities.length === 0) break;
    startIndex += payload.vulnerabilities.length;
  }
  return {
    advisories: selectNvdAdvisories(vulnerabilities, { source, accept, urlFor }),
    sourceLabel: label,
    rawCount: vulnerabilities.length
  };
}

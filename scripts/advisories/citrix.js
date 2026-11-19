import { safeHttpUrl, unique } from '../lib/text.js';
import { NVD_CVE_FEED, classifyNvdCve, retainSourceAdvisories, retrieveNvdAdvisories } from './nvd.js';

export const CITRIX_ADVISORY_PAGE = 'https://support.citrix.com/support-home/topic-article-list?trendingCategory=20&trendingTopicName=Security%20Bulletin';

const NETSCALER = /netscaler/i;
const ADC_OR_GATEWAY = /\badc\b|application delivery controller|application_delivery_controller|netscaler gateway|netscaler_gateway/i;
const CTX_BULLETIN = /CTX\d{4,}/i;
const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, informational: 1, unrated: 0 };

export function citrixBulletinUrl(cve) {
  const refs = Array.isArray(cve?.references) ? cve.references : [];
  for (const ref of refs) {
    const url = safeHttpUrl(ref?.url);
    if (url && CTX_BULLETIN.test(url)) return url;
  }
  return '';
}

function bulletinId(url) {
  const match = String(url || '').match(CTX_BULLETIN);
  return match ? match[0].toUpperCase() : '';
}

function highestSeverity(items) {
  return items.reduce((best, item) => (
    (SEVERITY_RANK[item?.severity] || 0) > (SEVERITY_RANK[best] || 0) ? item.severity : best
  ), 'unrated');
}

export function isNetScalerAdcOrGateway({ description = '', cpes = '' } = {}) {
  const text = `${description}\n${cpes}`;
  return NETSCALER.test(text) && ADC_OR_GATEWAY.test(text);
}

export function classifyCitrixAdvisory(entry) {
  return classifyNvdCve(entry, {
    source: 'citrix',
    accept: isNetScalerAdcOrGateway,
    urlFor: citrixBulletinUrl
  });
}

export function bundleCitrixAdvisories(items) {
  const groups = new Map();
  const alone = [];
  for (const item of items || []) {
    const bulletin = bulletinId(item?.url);
    if (!bulletin) {
      if (item) alone.push(item);
      continue;
    }
    if (!groups.has(bulletin)) groups.set(bulletin, []);
    groups.get(bulletin).push(item);
  }
  const bundled = [...groups.entries()].map(([bulletin, group]) => {
    const sorted = [...group].sort((left, right) => String(right.publishedAt).localeCompare(String(left.publishedAt)));
    const newest = sorted[0];
    const cves = unique(sorted.flatMap((item) => item.cves || [])).sort();
    return {
      id: `citrix:${bulletin}`,
      source: 'citrix',
      title: bulletin,
      url: newest.url,
      cves,
      severity: highestSeverity(sorted),
      publishedAt: newest.publishedAt,
      summary: cves.length === 1 ? newest.summary : ''
    };
  });
  return [...bundled, ...alone].sort((left, right) => String(right.publishedAt).localeCompare(String(left.publishedAt)));
}

export function retainCitrixAdvisories(incoming, previous, options = {}) {
  const retentionDays = Number.isFinite(options.retentionDays) && options.retentionDays > 0 ? options.retentionDays : 7;
  return retainSourceAdvisories(incoming, previous, { ...options, source: 'citrix', retentionDays });
}

export async function retrieveCitrixAdvisories({ feedUrl = NVD_CVE_FEED, ...options } = {}) {
  const result = await retrieveNvdAdvisories({
    ...options,
    feedUrl,
    keyword: 'NetScaler',
    source: 'citrix',
    accept: isNetScalerAdcOrGateway,
    urlFor: citrixBulletinUrl,
    label: 'NetScaler advisories'
  });
  return { ...result, advisories: bundleCitrixAdvisories(result.advisories) };
}

import { parseRssItems } from '../lib/rss.js';
import { safeHttpUrl, unique } from '../lib/text.js';

export const CISCO_ASAV_RELEASE_NOTES = 'https://www.cisco.com/c/en/us/td/docs/security/asa/asa924/release/notes/asarn924.html';
export const CISCO_ASAV_ADVISORY_FEED = 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml';
export const CISCO_SOFTWARE_CHECKER = 'https://sec.cloudapps.cisco.com/security/center/softwarechecker.x';
const CISCO_ASAV_PLATFORM = '277511';
export const CHECKPOINT_19100_DOWNLOADS = 'https://sc1.checkpoint.com/documents/Jumbo_HFA/R82.20/Jumbo/Jumbo_Maintrain/R82.20/Downloads.html';
export const CHECKPOINT_19100_ISSUES = 'https://sc1.checkpoint.com/documents/Jumbo_HFA/R82.20/Jumbo/Jumbo_Maintrain/R82.20/All_Resolved_Issues.html';

const CVE_ID = /CVE-\d{4}-\d{4,7}/g;
const ASA_TITLE = /adaptive security appliance/i;
const MAX_ASA_ADVISORIES = 8;

export function compareVersions(left, right) {
  const a = String(left || '').split('.').map((part) => Number(part) || 0);
  const b = String(right || '').split('.').map((part) => Number(part) || 0);
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const diff = (a[index] || 0) - (b[index] || 0);
    if (diff) return diff;
  }
  return 0;
}

function maxVersion(versions) {
  return versions.reduce((best, version) => (best == null || compareVersions(version, best) > 0 ? version : best), null);
}

function plain(value) {
  return String(value || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

export function parseRecommendedAsaRelease(html, train) {
  const text = plain(html);
  const pattern = new RegExp(`\\b(${String(train).replace('.', '\\.')}(?:\\.\\d+)*)\\s*\\(recommended\\)`, 'gi');
  const versions = [];
  for (const match of text.matchAll(pattern)) versions.push(match[1]);
  return maxVersion(versions);
}

export function parseAsaFirstFixed(html, train) {
  const tables = String(html || '').split(/<table\b/i).slice(1);
  for (const table of tables) {
    const heading = plain(table.slice(0, 1200));
    if (!/ASA Software Release/i.test(heading) || !/First Fixed Release/i.test(heading)) continue;
    for (const row of table.split(/<tr\b/i).slice(1)) {
      const cells = [...row.matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/gi)].map((match) => plain(match[1]));
      if (cells.length < 2 || cells[0] !== train) continue;
      const fixed = cells[1].match(/\d+(?:\.\d+){2,3}/);
      return fixed ? fixed[0] : null;
    }
  }
  return null;
}

export function parseCoverageAdvisory(html) {
  const match = String(html || '').match(/complete fix coverage[\s\S]{0,500}?href="(https:\/\/sec\.cloudapps\.cisco\.com\/security\/center\/content\/CiscoSecurityAdvisory\/[^"#\s]+)/i);
  return match ? match[1] : '';
}

export function parseCheckpointTakes(html) {
  const text = plain(html);
  const takes = [];
  const seen = new Set();
  for (const match of text.matchAll(/Take\s+(\d+)\s*-\s*(Initial Adoption|Wide Adoption)/gi)) {
    const take = Number(match[1]);
    if (seen.has(take)) continue;
    seen.add(take);
    takes.push({ take, adoption: match[2] });
  }
  return takes.sort((left, right) => right.take - left.take);
}

export function parseCheckpointTakeCves(html) {
  const parts = String(html || '').split(/<h2\b[^>]*>\s*Take\s+(\d+)\s*<\/h2>/i);
  const byTake = [];
  for (let index = 1; index < parts.length; index += 2) {
    const take = Number(parts[index]);
    const body = parts[index + 1] || '';
    const next = body.search(/<h2\b/i);
    const section = next === -1 ? body : body.slice(0, next);
    byTake.push({ take, cves: unique(section.match(CVE_ID) || []).sort() });
  }
  return byTake.sort((left, right) => right.take - left.take);
}

function ciscoBuild({ name, train, releaseNotesHtml, advisories }) {
  const recommended = parseRecommendedAsaRelease(releaseNotesHtml, train);
  const pages = (advisories || []).map((page) => ({
    url: safeHttpUrl(page.url) || '',
    cves: unique(String(page.html || '').match(CVE_ID) || []).sort(),
    firstFixed: parseAsaFirstFixed(page.html, train),
    coverageUrl: parseCoverageAdvisory(page.html)
  })).filter((page) => page.url);
  const fixed = pages.filter((page) => page.firstFixed);
  const clearFrom = maxVersion(fixed.map((page) => page.firstFixed));
  if (!recommended || !clearFrom) return null;
  const sources = new Set(fixed.filter((page) => page.firstFixed === clearFrom).map((page) => page.url));
  const cves = unique([
    ...pages.filter((page) => sources.has(page.url)).flatMap((page) => page.cves),
    ...pages.filter((page) => sources.has(page.coverageUrl)).flatMap((page) => page.cves)
  ]).sort();
  return {
    id: 'cisco-asav',
    name: name || 'Cisco Secure Firewall ASA Virtual',
    recommended,
    recommendedDetail: '',
    clearFrom,
    note: cves.join(' · '),
    url: ciscoCheckerUrl(clearFrom),
    linkLabel: `${train} first fixed ${clearFrom}`
  };
}

function ciscoCheckerUrl(clearFrom) {
  const parts = String(clearFrom || '').split('.');
  const release = parts.length > 3 ? parts.slice(0, 3).join('.') : String(clearFrom || '');
  const url = new URL(CISCO_SOFTWARE_CHECKER);
  url.searchParams.set('platformCode', CISCO_ASAV_PLATFORM);
  url.searchParams.set('productSelected', 'ASA');
  url.searchParams.set('selectedMethod', 'A');
  url.searchParams.set('captchaPage', 'true');
  url.searchParams.set('versionNamesSelected', release);
  url.searchParams.set('advisoryType', '0');
  url.hash = '~onStep3';
  return safeHttpUrl(url.href);
}

function checkpointBuild({ name, release, downloadsHtml, issuesHtml, downloadsUrl }) {
  const takes = parseCheckpointTakes(downloadsHtml);
  const recommendedTake = takes[0]?.take;
  const resolved = parseCheckpointTakeCves(issuesHtml);
  const clearTake = resolved.find((item) => item.cves.length > 0)?.take;
  if (!recommendedTake || !clearTake) return null;
  return {
    id: 'checkpoint-19100',
    name: name || 'Check Point Quantum Force 19100',
    recommended: `${release} Take ${recommendedTake}`,
    recommendedDetail: 'Jumbo Hotfix Accumulator',
    clearFrom: `Take ${clearTake}`,
    note: '',
    url: downloadsUrl,
    linkLabel: `${release} Jumbo Take ${recommendedTake}`
  };
}

function asaAdvisories(xml) {
  return parseRssItems(xml)
    .filter((item) => ASA_TITLE.test(item.title || '') && !/advance notification/i.test(item.title || ''))
    .sort((left, right) => Date.parse(right.pubDate || 0) - Date.parse(left.pubDate || 0))
    .slice(0, MAX_ASA_ADVISORIES);
}

const BROWSER_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'Accept-Language': 'en-GB,en;q=0.9'
};

function rejectedMessage(result, fallback) {
  return result.reason?.message || fallback;
}

export async function retrieveRecommendedBuilds({ http, config = {} } = {}) {
  const section = config.builds || {};
  if (section.enabled === false) return { builds: [] };
  const cisco = section.ciscoAsav || {};
  const checkpoint = section.checkpoint19100 || {};
  const train = cisco.train || '9.24';
  const release = checkpoint.release || 'R82.20';
  const releaseNotesUrl = cisco.releaseNotesUrl || CISCO_ASAV_RELEASE_NOTES;
  const feedUrl = cisco.feedUrl || CISCO_ASAV_ADVISORY_FEED;
  const downloadsUrl = checkpoint.downloadsUrl || CHECKPOINT_19100_DOWNLOADS;
  const issuesUrl = checkpoint.issuesUrl || CHECKPOINT_19100_ISSUES;
  const [notes, feed, downloads, issues] = await Promise.allSettled([
    http.text(releaseNotesUrl, { label: 'Cisco ASA release notes', headers: BROWSER_HEADERS }),
    http.text(feedUrl, { label: 'Cisco advisory feed' }),
    http.text(downloadsUrl, { label: 'Check Point R82.20 Jumbo downloads' }),
    http.text(issuesUrl, { label: 'Check Point R82.20 Jumbo issues' })
  ]);
  const warnings = [];
  let ciscoCard = null;
  if (notes.status === 'fulfilled' && feed.status === 'fulfilled') {
    try {
      const advisories = [];
      for (const item of asaAdvisories(feed.value)) {
        const url = safeHttpUrl(String(item.link || item.guid || '').split('?')[0]);
        if (!url) continue;
        const html = await http.text(url, { label: 'Cisco ASA advisory' });
        advisories.push({ url, html });
      }
      ciscoCard = ciscoBuild({ name: cisco.name, train, releaseNotesHtml: notes.value, advisories });
      if (!ciscoCard) warnings.push('Cisco ASA pages did not include a recommended build');
    } catch (error) {
      warnings.push(error?.message || 'Cisco ASA advisory read failed');
    }
  } else {
    const reason = notes.status === 'rejected' ? notes : feed;
    warnings.push(rejectedMessage(reason, 'Cisco ASA pages could not be read'));
  }
  let checkpointCard = null;
  if (downloads.status === 'fulfilled' && issues.status === 'fulfilled') {
    checkpointCard = checkpointBuild({
      name: checkpoint.name,
      release,
      downloadsHtml: downloads.value,
      issuesHtml: issues.value,
      downloadsUrl
    });
    if (!checkpointCard) warnings.push('Check Point pages did not include a recommended build');
  } else {
    const reason = downloads.status === 'rejected' ? downloads : issues;
    warnings.push(rejectedMessage(reason, 'Check Point pages could not be read'));
  }
  const builds = [ciscoCard, checkpointCard].filter(Boolean);
  if (!builds.length) throw new Error(warnings[0] || 'Recommended build pages did not include a version');
  return { builds, warnings };
}

import { createEvent } from '../lib/event.js';
import { stableId, toPlainText } from '../lib/text.js';

const PAGE = 'http://status.nasstar.com/';
const FEED = 'https://www.eclipse.net.uk/index.cfm?id=statusupdate&relocate=1';
const MONTHS = {
  jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
  jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11
};

function decodeMarkup(value) {
  return String(value || '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'");
}

// Nasstar prints UK wall time and does not include a zone.
function londonWallTime(year, month, day, hour, minute) {
  const guess = Date.UTC(year, month, day, hour, minute);
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/London',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(new Date(guess)).filter((part) => part.type !== 'literal').map((part) => [part.type, Number(part.value)]));
  const shown = Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute);
  return new Date(guess - (shown - guess)).toISOString();
}

export function parseNasstarTimestamp(value) {
  const match = String(value || '').match(/(\d{1,2})\s+([A-Za-z]{3,})\s+(\d{4})\s+at\s+(\d{1,2}):(\d{2})/);
  if (!match) return null;
  const month = MONTHS[match[2].slice(0, 3).toLowerCase()];
  const day = Number(match[1]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  if (month === undefined || day < 1 || day > 31 || hour > 23 || minute > 59) return null;
  return londonWallTime(Number(match[3]), month, day, hour, minute);
}

function cellText(row, className) {
  const match = row.match(new RegExp(`<td\\b[^>]*class="[^"]*${className}[^"]*"[^>]*>([\\s\\S]*?)<\\/td>`, 'i'));
  return match ? toPlainText(match[1]) : '';
}

function iconName(row) {
  const match = row.match(/\bbi-([a-z0-9-]+)/i);
  return match ? `bi-${match[1].toLowerCase()}` : '';
}

function portfoliosIn(html) {
  const found = [];
  const pattern = /<h5\b[^>]*class="[^"]*card-title[^"]*"[^>]*>\s*([^<]+?)\s*<\/h5>/gi;
  let match = pattern.exec(html);
  while (match) {
    found.push({ index: match.index, name: toPlainText(match[1]) });
    match = pattern.exec(html);
  }
  return found;
}

// The popover stores raw HTML in data-content, including quoted links.
// The attribute ends at the quote immediately before the status icon.
function incidentPopovers(row) {
  const found = [];
  let from = 0;
  while (from < row.length) {
    const start = row.indexOf('iconforincident', from);
    if (start < 0) break;
    const svg = row.indexOf('<svg', start);
    const closeAnchor = row.indexOf('</a>', start);
    const contentAt = row.indexOf('data-content="', start);
    const limit = svg === -1 ? closeAnchor : svg;
    let content = '';
    if (contentAt !== -1 && (limit === -1 || contentAt < limit)) {
      const end = limit === -1 ? -1 : row.lastIndexOf('">', limit);
      if (end > contentAt) content = decodeMarkup(row.slice(contentAt + 'data-content="'.length, end));
    }
    const titleAt = row.indexOf('title="', start);
    let title = '';
    if (titleAt !== -1 && titleAt < start + 800 && (contentAt === -1 || titleAt < contentAt)) {
      const titleEnd = row.indexOf('"', titleAt + 'title="'.length);
      if (titleEnd !== -1) title = toPlainText(row.slice(titleAt + 'title="'.length, titleEnd));
    }
    found.push({ title, content });
    from = closeAnchor === -1 ? start + 'iconforincident'.length : closeAnchor + 4;
  }
  return found;
}

function serviceRows(html) {
  const text = String(html || '');
  const portfolios = portfoliosIn(text);
  const rows = [];
  const pattern = /<tr\b([^>]*)class="[^"]*servicerow[^"]*"([^>]*)>([\s\S]*?)<\/tr>/gi;
  let match = pattern.exec(text);
  while (match) {
    const attrs = `${match[1]} ${match[2]}`;
    const row = match[3];
    const internal = /\bid="INTERNAL_/i.test(attrs) || /\bid="INTERNAL_/i.test(row);
    const portfolio = [...portfolios].reverse().find((item) => item.index < match.index)?.name || '';
    if (!internal) {
      rows.push({
        name: cellText(row, 'servicename'),
        portfolio,
        headline: cellText(row, 'serviceheadline'),
        icon: iconName(row),
        popovers: incidentPopovers(row)
      });
    }
    match = pattern.exec(text);
  }
  return rows;
}

function operational(row) {
  if (row.popovers.length) return false;
  if (/no service issues|fully operational|working normally/i.test(row.headline)) return true;
  if (/resolved|restored/i.test(row.headline)) return false;
  return /bi-check-circle/.test(row.icon);
}

function kindFor(headline, icon, now, scheduledFor) {
  if (/resolved|restored/i.test(headline)) {
    return { eventType: 'incident', severity: 'minor', status: 'resolved' };
  }
  if (/planned maintenance/i.test(headline)) {
    const future = scheduledFor && new Date(scheduledFor) > now;
    return { eventType: 'maintenance', severity: 'maintenance', status: future ? 'scheduled' : 'in_progress' };
  }
  if (/maintenance/i.test(headline)) {
    return { eventType: 'maintenance', severity: 'maintenance', status: 'in_progress' };
  }
  if (/outage/i.test(headline) || /bi-exclamation-square/.test(icon)) {
    return { eventType: 'incident', severity: 'major', status: 'investigating' };
  }
  if (/intermittent|partial/i.test(headline)) {
    return { eventType: 'incident', severity: 'partial', status: 'investigating' };
  }
  if (/slow|degrad/i.test(headline) || /bi-exclamation-triangle/.test(icon)) {
    return { eventType: 'incident', severity: 'degraded', status: 'monitoring' };
  }
  if (/advisory/i.test(headline)) {
    return { eventType: 'incident', severity: 'minor', status: 'monitoring' };
  }
  if (/monitoring/i.test(headline)) {
    return { eventType: 'incident', severity: 'minor', status: 'monitoring' };
  }
  return { eventType: 'incident', severity: 'minor', status: 'investigating' };
}

function timeline(content) {
  const items = [];
  const pattern = /<li\b([^>]*)>([\s\S]*?)<\/li>/gi;
  let match = pattern.exec(content);
  while (match) {
    const attrs = match[1];
    const body = match[2];
    if (!/\bid=updatecircleitem\b/i.test(attrs) && !/next update due/i.test(body)) {
      const when = parseNasstarTimestamp(body);
      if (when) items.push({ when });
    }
    match = pattern.exec(content);
  }
  return items.sort((left, right) => left.when.localeCompare(right.when));
}

function subjectFrom(content) {
  const marked = content.match(/<em>\s*(CS\d{5,}[^<]*)<\/em>/i);
  if (marked) return toPlainText(marked[1]);
  const loose = content.match(/\bCS\d{5,}\b[^<]{0,160}/i);
  return loose ? toPlainText(loose[0]) : '';
}

function messageFrom(content) {
  const current = content.match(/<div\b[^>]*class=incident[^>]*>([\s\S]*?)<\/div>/i);
  return current ? toPlainText(current[1]) : '';
}

function headlineFrom(row, popover) {
  const fromTitle = popover?.title?.match(/\(([^)]+)\)/)?.[1] || '';
  return toPlainText(fromTitle || row.headline);
}

function eventFrom(row, popover, now) {
  const content = popover?.content || '';
  const headline = headlineFrom(row, popover);
  const updates = timeline(content);
  const startedAt = updates[0]?.when || null;
  const updatedAt = updates.at(-1)?.when || startedAt;
  const kind = kindFor(headline, row.icon, now, startedAt);
  const closed = kind.status === 'resolved' || kind.status === 'completed';
  if (closed && !updatedAt) return null;
  const subject = subjectFrom(content);
  const ticket = (subject || content).match(/\b(CS\d{5,})\b/i);
  const summary = messageFrom(content) || subject || headline;
  const maintenance = kind.eventType === 'maintenance';
  const scheduledUntil = maintenance && updates.length > 1 ? updates.at(-1).when : null;
  return createEvent({
    id: ticket ? `nasstar-${ticket[1].toUpperCase()}` : stableId('nasstar', `${row.name}|${headline}|${subject}`),
    provider: 'Nasstar',
    sourceProvider: 'nasstar',
    eventType: kind.eventType,
    title: subject ? `${row.name}: ${subject}` : `${row.name}: ${headline || 'Service issue'}`,
    status: kind.status,
    severity: kind.severity,
    affectedServices: [row.name],
    affectedComponents: [row.name],
    locations: [],
    isGlobal: false,
    startedAt: maintenance ? null : startedAt,
    updatedAt,
    endedAt: closed ? updatedAt : null,
    scheduledFor: maintenance ? startedAt : null,
    scheduledUntil: maintenance && scheduledUntil !== startedAt ? scheduledUntil : null,
    summary,
    sourceUrl: PAGE
  });
}

export function classifyNasstarPage(html, now = new Date()) {
  const moment = now instanceof Date ? now : new Date(now);
  return serviceRows(html).flatMap((row) => {
    if (!row.name || operational(row)) return [];
    const popovers = row.popovers.length ? row.popovers : [null];
    return popovers.map((popover) => eventFrom(row, popover, moment)).filter(Boolean);
  });
}

export async function retrieve(ctx) {
  const feedUrl = ctx.providerConfig.feedUrl || FEED;
  const html = await ctx.http.text(feedUrl, { label: 'Nasstar status' });
  const rows = serviceRows(html);
  if (!rows.length) throw new Error('Nasstar status returned an unexpected payload');
  const now = ctx.now instanceof Date ? ctx.now : new Date();
  return {
    events: classifyNasstarPage(html, now),
    sourceLabel: 'Nasstar status',
    warnings: []
  };
}

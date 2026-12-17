import { CHECKPOINT_ADVISORY_FEED, CHECKPOINT_ADVISORY_PAGE, retainCheckpointAdvisories, retrieveCheckpointAdvisories } from './advisories/checkpoint.js';
import { CISCO_ADVISORY_FEED, CISCO_ADVISORY_PAGE, retainCiscoAdvisories, retrieveCiscoAdvisories } from './advisories/cisco-psirt.js';
import { CITRIX_ADVISORY_PAGE, retainCitrixAdvisories, retrieveCitrixAdvisories } from './advisories/citrix.js';
import { F5_ADVISORY_PAGE, retainF5Advisories, retrieveF5Advisories } from './advisories/f5.js';
import { NVD_CVE_FEED } from './advisories/nvd.js';
import { retrieveRecommendedBuilds } from './builds/recommended.js';
import { decideInclusion } from './filter.js';
import { createHttp } from './lib/http.js';
import { publicError } from './lib/text.js';
import { PROVIDERS } from './providers/index.js';

function reasonCounts(events) {
  const counts = {};
  for (const event of events) {
    const reason = event.inclusionReason || 'No reason recorded';
    counts[reason] = (counts[reason] || 0) + 1;
  }
  return counts;
}

const SNAPSHOT_SOURCES = new Set(['checkpoint', 'citrix', 'f5']);

function advisoriesBySource(advisories) {
  const grouped = { cisco: [], checkpoint: [], citrix: [], f5: [] };
  for (const item of advisories || []) {
    if (!item) continue;
    if (SNAPSHOT_SOURCES.has(item.source)) grouped[item.source].push(item);
    else grouped.cisco.push(item);
  }
  return grouped;
}

function snapshotAdvisoryTask({
  config,
  configKey,
  enabledWhenMissing,
  storedItems,
  previousFeed,
  now,
  http,
  log,
  readOverride,
  defaultFeed,
  defaultPage,
  defaultDays,
  defaultLabel,
  logName,
  retain,
  retrieve
}) {
  const configured = config.advisories?.[configKey];
  const section = configured || (enabledWhenMissing ? { enabled: true } : { enabled: false });
  const retentionDays = Number(section.retentionDays) > 0 ? Number(section.retentionDays) : defaultDays;
  const feedUrl = section.feedUrl || defaultFeed;
  const statusPageUrl = section.statusPageUrl || defaultPage;
  const keep = (incoming) => retain(incoming, storedItems, { now, retentionDays });
  const feedFrom = (advisories, previous, { stale, error, rawCount }) => ({
    sourceLabel: previous?.sourceLabel || defaultLabel,
    feedUrl,
    statusPageUrl,
    lastSuccess: stale ? (previous?.lastSuccess || null) : now.toISOString(),
    stale,
    error,
    hasCache: advisories.length > 0,
    rawCount: rawCount ?? previous?.rawCount ?? 0,
    shownCount: advisories.length,
    retentionDays
  });
  if (section.enabled === false) return Promise.resolve({ advisories: [], feed: null });
  const readHere = (readOverride ?? typeof window === 'undefined') && section.enabled !== false;
  if (!readHere) {
    return Promise.resolve().then(() => {
      const advisories = keep([]);
      return {
        advisories,
        feed: previousFeed ? {
          ...previousFeed,
          retentionDays,
          shownCount: advisories.length,
          hasCache: advisories.length > 0 || previousFeed.hasCache === true
        } : null
      };
    });
  }
  return retrieve({ http, feedUrl, now, retentionDays }).then((result) => {
    const advisories = keep(result.advisories);
    return {
      advisories,
      feed: {
        ...feedFrom(advisories, null, { stale: false, error: null, rawCount: result.rawCount }),
        sourceLabel: result.sourceLabel || defaultLabel
      }
    };
  }).catch((error) => {
    const message = publicError(error);
    log(`[${logName}] retrieval failed: ${message}`);
    const advisories = keep([]);
    return {
      advisories,
      feed: feedFrom(advisories, previousFeed, {
        stale: true,
        error: message,
        rawCount: previousFeed?.rawCount || 0
      })
    };
  });
}

export async function collectStatus({
  config,
  previous = null,
  env = {},
  log = () => {},
  now = new Date(),
  http = createHttp(),
  readCheckpoint,
  readCitrix,
  readF5,
  readBuilds,
  inBrowser
} = {}) {
  const usablePrevious = previous && previous.mock !== true ? previous : null;
  const browserRun = inBrowser === true || (inBrowser !== false && typeof window !== 'undefined');
  const settings = {
    now,
    recentlyResolvedHours: config.recentlyResolvedHours,
    maintenanceLookAheadDays: config.maintenanceLookAheadDays
  };
  const enabled = PROVIDERS.filter((provider) => config.providers?.[provider.id]?.enabled);
  const stored = advisoriesBySource(usablePrevious?.advisories);
  const advisoryConfig = config.advisories?.cisco || { enabled: true };
  const retentionDays = Number(advisoryConfig.retentionDays) > 0 ? Number(advisoryConfig.retentionDays) : 7;
  const keepAdvisories = (incoming) => retainCiscoAdvisories(incoming, stored.cisco, { now, retentionDays });
  const advisoryTask = advisoryConfig.enabled === false
    ? Promise.resolve(null)
    : retrieveCiscoAdvisories({
      http,
      feedUrl: advisoryConfig.feedUrl || CISCO_ADVISORY_FEED
    }).then((result) => {
      const advisories = keepAdvisories(result.advisories);
      return {
        advisories,
        feed: {
          sourceLabel: result.sourceLabel,
          feedUrl: advisoryConfig.feedUrl || CISCO_ADVISORY_FEED,
          statusPageUrl: advisoryConfig.statusPageUrl || CISCO_ADVISORY_PAGE,
          lastSuccess: now.toISOString(),
          stale: false,
          error: null,
          hasCache: true,
          rawCount: result.rawCount,
          shownCount: advisories.length,
          retentionDays
        }
      };
    }).catch((error) => {
      const message = publicError(error);
      log(`[cisco-advisories] retrieval failed: ${message}`);
      const advisories = keepAdvisories([]);
      const previousFeed = usablePrevious?.advisoryFeed;
      return {
        advisories,
        feed: {
          sourceLabel: previousFeed?.sourceLabel || 'Cisco PSIRT',
          feedUrl: advisoryConfig.feedUrl || CISCO_ADVISORY_FEED,
          statusPageUrl: advisoryConfig.statusPageUrl || CISCO_ADVISORY_PAGE,
          lastSuccess: previousFeed?.lastSuccess || null,
          stale: true,
          error: message,
          hasCache: advisories.length > 0,
          rawCount: previousFeed?.rawCount || 0,
          shownCount: advisories.length,
          retentionDays
        }
      };
    });
  const checkpointTask = snapshotAdvisoryTask({
    config,
    configKey: 'checkpoint',
    enabledWhenMissing: true,
    storedItems: stored.checkpoint,
    previousFeed: usablePrevious?.checkpointFeed,
    now,
    http,
    log,
    readOverride: readCheckpoint,
    defaultFeed: CHECKPOINT_ADVISORY_FEED,
    defaultPage: CHECKPOINT_ADVISORY_PAGE,
    defaultDays: 30,
    defaultLabel: 'Check Point advisories',
    logName: 'checkpoint-advisories',
    retain: retainCheckpointAdvisories,
    retrieve: retrieveCheckpointAdvisories
  });
  const citrixTask = snapshotAdvisoryTask({
    config,
    configKey: 'citrix',
    enabledWhenMissing: false,
    storedItems: stored.citrix,
    previousFeed: usablePrevious?.citrixFeed,
    now,
    http,
    log,
    readOverride: readCitrix,
    defaultFeed: NVD_CVE_FEED,
    defaultPage: CITRIX_ADVISORY_PAGE,
    defaultDays: 7,
    defaultLabel: 'NetScaler advisories',
    logName: 'citrix-advisories',
    retain: retainCitrixAdvisories,
    retrieve: retrieveCitrixAdvisories
  });
  const f5Task = snapshotAdvisoryTask({
    config,
    configKey: 'f5',
    enabledWhenMissing: false,
    storedItems: stored.f5,
    previousFeed: usablePrevious?.f5Feed,
    now,
    http,
    log,
    readOverride: readF5,
    defaultFeed: NVD_CVE_FEED,
    defaultPage: F5_ADVISORY_PAGE,
    defaultDays: 7,
    defaultLabel: 'F5 BIG-IP advisories',
    logName: 'f5-advisories',
    retain: retainF5Advisories,
    retrieve: retrieveF5Advisories
  });
  const settled = await Promise.all(enabled.map(async (provider) => {
    const providerConfig = config.providers[provider.id];
    if (browserRun && provider.snapshotOnly) {
      const cachedEvents = usablePrevious?.events?.filter((event) => event.sourceProvider === provider.id) || [];
      const previousMeta = usablePrevious?.providers?.[provider.id];
      const hasCache = Boolean(previousMeta?.hasCache) || cachedEvents.length > 0;
      log(`[${provider.id}] browser is using the published snapshot`);
      return {
        id: provider.id,
        events: cachedEvents,
        meta: {
          id: provider.id,
          name: provider.name,
          sourceLabel: previousMeta?.sourceLabel || 'Published snapshot',
          statusPageUrl: providerConfig.statusPageUrl || previousMeta?.statusPageUrl || '',
          lastSuccess: previousMeta?.lastSuccess || null,
          stale: false,
          error: null,
          hasCache,
          rawCount: previousMeta?.rawCount ?? cachedEvents.length,
          includedCount: cachedEvents.filter((event) => event.included).length,
          excludedCount: cachedEvents.filter((event) => event.included === false).length,
          exclusionReasons: previousMeta?.exclusionReasons || {},
          warnings: previousMeta?.warnings || []
        }
      };
    }
    try {
      const result = await provider.run({ http, providerConfig, env, log, now });
      const decided = result.events.map((event) => decideInclusion(event, providerConfig, settings));
      const included = decided.filter((event) => event.included);
      const excluded = decided.filter((event) => !event.included);
      const exclusionReasons = reasonCounts(excluded);
      log(`[${provider.id}] retrieved`);
      log(`[${provider.id}] raw=${result.events.length} included=${included.length} excluded=${excluded.length}`);
      for (const [reason, count] of Object.entries(exclusionReasons)) {
        log(`[${provider.id}] excluded ${count}: ${reason}`);
      }
      return {
        id: provider.id,
        events: decided,
        meta: {
          id: provider.id,
          name: provider.name,
          sourceLabel: result.sourceLabel,
          statusPageUrl: providerConfig.statusPageUrl || '',
          lastSuccess: now.toISOString(),
          stale: false,
          error: null,
          hasCache: true,
          rawCount: result.events.length,
          includedCount: included.length,
          excludedCount: excluded.length,
          exclusionReasons,
          warnings: result.warnings || []
        }
      };
    } catch (error) {
      const message = publicError(error);
      log(`[${provider.id}] retrieval failed: ${message}`);
      const cachedEvents = usablePrevious?.events?.filter((event) => event.sourceProvider === provider.id) || [];
      const previousMeta = usablePrevious?.providers?.[provider.id];
      const hasCache = Boolean(previousMeta?.hasCache) || cachedEvents.length > 0;
      return {
        id: provider.id,
        events: cachedEvents,
        meta: {
          id: provider.id,
          name: provider.name,
          sourceLabel: previousMeta?.sourceLabel || 'Unavailable',
          statusPageUrl: providerConfig.statusPageUrl || '',
          lastSuccess: previousMeta?.lastSuccess || null,
          stale: true,
          error: message,
          hasCache,
          rawCount: previousMeta?.rawCount || cachedEvents.length,
          includedCount: cachedEvents.filter((event) => event.included).length,
          excludedCount: cachedEvents.filter((event) => !event.included).length,
          exclusionReasons: previousMeta?.exclusionReasons || reasonCounts(cachedEvents.filter((event) => !event.included)),
          warnings: previousMeta?.warnings || []
        }
      };
    }
  }));

  const providers = {};
  const events = [];
  for (const item of settled) {
    providers[item.id] = item.meta;
    events.push(...item.events);
  }
  events.sort((left, right) => String(left.id).localeCompare(String(right.id)));
  const buildsTask = (async () => {
    const previousBuilds = Array.isArray(usablePrevious?.builds) ? usablePrevious.builds : [];
    const previousFeed = usablePrevious?.buildsFeed || null;
    const enabled = config.builds?.enabled !== false && config.builds;
    if (!enabled || readBuilds !== true) {
      return { builds: previousBuilds, feed: previousFeed };
    }
    try {
      const result = await retrieveRecommendedBuilds({ http, config });
      const warnings = [...(result.warnings || [])];
      const fresh = new Map(result.builds.map((item) => [item.id, item]));
      const builds = [];
      const seen = new Set();
      for (const previous of previousBuilds) {
        if (!previous?.id || seen.has(previous.id)) continue;
        seen.add(previous.id);
        const next = fresh.get(previous.id);
        if (next) builds.push(next);
        else {
          builds.push(previous);
          warnings.push(`Kept the previous ${previous.name || previous.id} build`);
        }
      }
      for (const item of result.builds) {
        if (!item?.id || seen.has(item.id)) continue;
        seen.add(item.id);
        builds.push(item);
      }
      for (const warning of warnings) log(`[builds] ${warning}`);
      return {
        builds,
        feed: {
          sourceLabel: 'Vendor recommended builds',
          lastSuccess: now.toISOString(),
          stale: false,
          error: warnings.length ? warnings.join(' ') : null,
          hasCache: builds.length > 0,
          shownCount: builds.length
        }
      };
    } catch (error) {
      const message = publicError(error);
      log(`[builds] retrieval failed: ${message}`);
      return {
        builds: previousBuilds,
        feed: {
          sourceLabel: previousFeed?.sourceLabel || 'Vendor recommended builds',
          lastSuccess: previousFeed?.lastSuccess || null,
          stale: true,
          error: message,
          hasCache: previousBuilds.length > 0,
          shownCount: previousBuilds.length
        }
      };
    }
  })();
  const [advisoryResult, checkpointResult, citrixResult, f5Result, buildsResult] = await Promise.all([
    advisoryTask,
    checkpointTask,
    citrixTask,
    f5Task,
    buildsTask
  ]);
  const advisories = [
    ...(advisoryResult?.advisories || []),
    ...(checkpointResult?.advisories || []),
    ...(citrixResult?.advisories || []),
    ...(f5Result?.advisories || [])
  ].sort((left, right) => String(right.publishedAt || '').localeCompare(String(left.publishedAt || '')));
  return {
    schemaVersion: 1,
    mock: false,
    mockNotice: null,
    organisation: config.organisation,
    dashboardTitle: config.dashboardTitle,
    timeZone: config.timeZone,
    generatedAt: now.toISOString(),
    refreshMinutes: config.refreshMinutes,
    maintenanceLookAheadDays: config.maintenanceLookAheadDays,
    recentlyResolvedHours: config.recentlyResolvedHours,
    providers,
    events,
    advisories,
    advisoryFeed: advisoryResult?.feed || null,
    checkpointFeed: checkpointResult?.feed || null,
    citrixFeed: citrixResult?.feed || null,
    f5Feed: f5Result?.feed || null,
    builds: buildsResult?.builds || [],
    buildsFeed: buildsResult?.feed || null
  };
}

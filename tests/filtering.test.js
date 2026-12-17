import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { feedBlockedInBrowser, overallStatus, providerStatus, statusFromEvents } from '../assets/status-model.js';
import { decideInclusion } from '../scripts/filter.js';
import { createEvent } from '../scripts/lib/event.js';
import { parseRssItems } from '../scripts/lib/rss.js';
import { buildMockDocument } from '../scripts/mock-data.js';
import { classifyAwsRssItem, extractAwsRegions } from '../scripts/providers/aws.js';
import { classifyAzureRssItem, classifyAzureServiceHealthEvent } from '../scripts/providers/azure.js';
import { extractAzureRegions } from '../scripts/providers/azure-regions.js';
import { ciscoSignals, classifyCiscoEvent } from '../scripts/providers/cisco-umbrella.js';
import { classifyCloudflareEvent } from '../scripts/providers/cloudflare.js';
import { classifyGcpIncident, classifyGcpPersonalizedEvent } from '../scripts/providers/gcp.js';
import { buildComponentIndex } from '../scripts/providers/statuspage.js';
import { classifyCiscoAdvisory, retainCiscoAdvisories, selectCiscoAdvisories } from '../scripts/advisories/cisco-psirt.js';
import { classifyCheckpointAdvisory, retainCheckpointAdvisories } from '../scripts/advisories/checkpoint.js';
import { bundleCitrixAdvisories, classifyCitrixAdvisory, isNetScalerAdcOrGateway, retainCitrixAdvisories, retrieveCitrixAdvisories } from '../scripts/advisories/citrix.js';
import { classifyF5Advisory, isBigIpLoadBalancer, retainF5Advisories } from '../scripts/advisories/f5.js';
import { collectStatus } from '../scripts/collect.js';
import {
  parseAsaFirstFixed,
  parseCheckpointTakeCves,
  parseCheckpointTakes,
  parseCoverageAdvisory,
  parseRecommendedAsaRelease,
  retrieveRecommendedBuilds
} from '../scripts/builds/recommended.js';
import { classifyGovWifiEvent } from '../scripts/providers/govwifi.js';
import { classifyOracleHealthReport, classifyOracleRssItem } from '../scripts/providers/oracle.js';
import { restorePublishedProviders } from '../scripts/lib/published-provider.js';
import { classifyNasstarPage, parseNasstarTimestamp, retrieve as retrieveNasstar } from '../scripts/providers/nasstar.js';
import { classifySynturaItem } from '../scripts/providers/syntura.js';

const config = JSON.parse(fs.readFileSync(new URL('../config/providers.json', import.meta.url)));
const now = new Date('2026-10-12T12:00:00.000Z');
const settings = {
  now,
  recentlyResolvedHours: config.recentlyResolvedHours,
  maintenanceLookAheadDays: config.maintenanceLookAheadDays
};

function event(partial) {
  return createEvent({
    provider: 'Azure',
    sourceProvider: 'azure',
    eventType: 'incident',
    status: 'investigating',
    severity: 'degraded',
    startedAt: '2026-10-12T10:00:00.000Z',
    updatedAt: '2026-10-12T11:00:00.000Z',
    title: 'Example',
    ...partial
  });
}

function inclusion(partial, providerId = 'azure') {
  return decideInclusion(event({ sourceProvider: providerId, ...partial }), config.providers[providerId], settings);
}

test('missing location is not treated as global', () => {
  const decision = inclusion({ id: 'missing', regions: [], locations: [], isGlobal: false });
  assert.equal(decision.included, false);
  assert.match(decision.inclusionReason, /unspecified/i);
});

test('explicit global Azure event is included and an East Asia event is not', () => {
  const globalEvent = inclusion({ id: 'global', isGlobal: true, title: 'Non-regional identity incident' });
  const asia = inclusion({ id: 'asia', regions: ['eastasia'], title: 'East Asia only' });
  const both = inclusion({ id: 'both', regions: ['uksouth', 'eastasia'] });
  assert.equal(globalEvent.included, true);
  assert.equal(globalEvent.badges.includes('Global'), true);
  assert.equal(asia.included, false);
  assert.equal(both.included, true);
  assert.deepEqual(both.matchedRegions, ['uksouth']);
  assert.match(both.inclusionReason, /UK South/);
});

test('resolved events follow the retention window', () => {
  const recent = inclusion({
    id: 'recent',
    regions: ['ukwest'],
    status: 'resolved',
    endedAt: '2026-10-12T09:00:00.000Z'
  });
  const old = inclusion({
    id: 'old',
    regions: ['uksouth'],
    status: 'resolved',
    endedAt: '2026-10-08T09:00:00.000Z'
  });
  assert.equal(recent.included, true);
  assert.equal(old.included, false);
  assert.match(old.inclusionReason, /retention/i);
});

test('maintenance outside the look-ahead window is excluded', () => {
  const far = inclusion({
    id: 'far',
    sourceProvider: 'ciscoUmbrella',
    provider: 'Cisco Umbrella',
    eventType: 'maintenance',
    status: 'scheduled',
    severity: 'maintenance',
    regions: ['eu'],
    scheduledFor: '2026-12-20T00:00:00.000Z',
    scheduledUntil: '2026-12-20T04:00:00.000Z'
  }, 'ciscoUmbrella');
  assert.equal(far.included, false);
  assert.match(far.inclusionReason, /look-ahead/i);
});

test('mock scenarios include the configured scope and exclude unrelated regions', () => {
  const document = buildMockDocument(config, now);
  const byId = Object.fromEntries(document.events.map((item) => [item.id, item]));
  assert.equal(document.mock, true);
  assert.match(document.mockNotice, /fictional/i);
  assert.equal(byId['mock-azure-uksouth'].included, true);
  assert.equal(byId['mock-azure-asia'].included, false);
  assert.equal(byId['mock-aws-london'].included, true);
  assert.equal(byId['mock-aws-us'].included, false);
  assert.equal(byId['mock-cisco-global'].included, true);
  assert.equal(byId['mock-cisco-eu-maint'].included, true);
  assert.equal(byId['mock-cisco-apac-maint'].included, false);
  assert.match(byId['mock-cisco-apac-maint'].inclusionReason, /blocked/i);
  assert.equal(byId['mock-cloudflare-lhr'].included, true);
  assert.equal(byId['mock-cloudflare-lhr'].badges.includes('London LHR'), true);
  assert.equal(byId['mock-cloudflare-sin'].included, false);
  assert.equal(byId['mock-oracle-london'].included, true);
  assert.equal(byId['mock-oracle-london'].badges.includes('UK South (London)'), true);
  assert.equal(byId['mock-oracle-ashburn'].included, false);
  assert.equal(byId['mock-oracle-global'].included, true);
  assert.equal(byId['mock-govwifi-maint'].included, true);
  assert.equal(byId['mock-syntura-maint'].included, true);
  assert.match(byId['mock-syntura-maint'].inclusionReason, /allow-list/i);
  assert.equal(byId['mock-gcp-cached'].included, true);
  assert.equal(byId['mock-resolved-recent'].included, true);
  assert.equal(byId['mock-resolved-old'].included, false);
  assert.equal(document.providers.gcp.stale, true);
  assert.equal(document.providers.gcp.hasCache, true);
  assert.equal(document.providers['example-empty'].hasCache, false);
  assert.equal(document.providers['example-empty'].stale, true);
  assert.equal(providerStatus([byId['mock-gcp-cached']], document.providers.gcp), 'degraded');
  assert.equal(providerStatus([], document.providers['example-empty']), 'unknown');
});

test('Cisco PSIRT items keep CVE advisories and drop advance notices', () => {
  const selected = selectCiscoAdvisories([
    {
      title: 'Cisco NX-OS Software NX-API Remote Code Execution Vulnerability',
      link: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-example?vs_f=rss',
      guid: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-example',
      pubDate: '2026-10-08 14:11:23.0',
      description: '&lt;p&gt;A vulnerability. Security Impact Rating: Critical. CVE-2026-76471.&lt;/p&gt;'
    },
    {
      title: 'Cisco Advance Notification for Publication of October 2026 Security Advisories',
      pubDate: '2026-10-09 12:00:00.0',
      description: 'Advance notice. CVE-2026-70001.'
    },
    {
      title: 'Cisco product update with no vulnerability identifier',
      pubDate: '2026-10-10 12:00:00.0',
      description: 'Security Impact Rating: High. No identifier in this item.'
    }
  ], 6);
  assert.equal(selected.length, 1);
  assert.equal(selected[0].severity, 'critical');
  assert.deepEqual(selected[0].cves, ['CVE-2026-76471']);
  assert.equal(selected[0].publishedAt, '2026-10-08T14:11:23Z');
  assert.equal(selected[0].url, 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-example');
  assert.equal(selected[0].source, 'cisco');
  assert.equal(classifyCiscoAdvisory({ title: '' }), null);
});

test('Cisco advisories stay for seven days and a failed read does not drop them', () => {
  const now = new Date('2026-10-13T12:00:00.000Z');
  const recent = { id: 'recent', title: 'Recent', publishedAt: '2026-10-12T09:00:00.000Z', cves: ['CVE-2026-10001'] };
  const weekOld = { id: 'week', title: 'Still in the week', publishedAt: '2026-10-06T12:00:00.000Z', cves: ['CVE-2026-10002'] };
  const expired = { id: 'old', title: 'Expired', publishedAt: '2026-10-05T12:00:00.000Z', cves: ['CVE-2026-10003'] };
  const incoming = { id: 'new', title: 'Published today', publishedAt: '2026-10-13T08:00:00.000Z', cves: ['CVE-2026-10004'] };
  const checkpoint = { id: 'checkpoint:1', source: 'checkpoint', title: 'CVE-2026-1', publishedAt: '2026-10-12T09:00:00.000Z', cves: ['CVE-2026-1'] };
  const citrix = { id: 'citrix:CVE-2026-2', source: 'citrix', title: 'CVE-2026-2', publishedAt: '2026-10-12T09:00:00.000Z', cves: ['CVE-2026-2'] };
  const f5 = { id: 'f5:CVE-2026-3', source: 'f5', title: 'CVE-2026-3', publishedAt: '2026-10-12T09:00:00.000Z', cves: ['CVE-2026-3'] };
  const kept = retainCiscoAdvisories([incoming], [recent, weekOld, expired, checkpoint, citrix, f5], { now, retentionDays: 7 });
  assert.deepEqual(kept.map((item) => item.id), ['new', 'recent', 'week']);
  const afterFailure = retainCiscoAdvisories([], kept, { now, retentionDays: 7 });
  assert.deepEqual(afterFailure.map((item) => item.id), ['new', 'recent', 'week']);
});

test('a browser-blocked feed with a saved snapshot stays on that snapshot', () => {
  const blocked = {
    hasCache: true,
    stale: true,
    error: 'Public Azure Status cannot be read from this browser',
    lastSuccess: '2026-10-12T12:34:29.538Z'
  };
  assert.equal(feedBlockedInBrowser(blocked), true);
  assert.equal(feedBlockedInBrowser({ ...blocked, hasCache: false }), false);
  assert.equal(feedBlockedInBrowser({ hasCache: true, stale: true, error: 'Public Azure Status timed out' }), false);
  assert.equal(providerStatus([], blocked), 'operational');
});

test('overall status does not claim operational when a provider has no cache', () => {
  assert.equal(overallStatus(['operational', 'unknown']), 'unknown');
  assert.equal(overallStatus(['major', 'unknown']), 'major');
  assert.equal(overallStatus(['operational', 'maintenance']), 'maintenance');
  assert.equal(statusFromEvents([]), 'operational');
});

test('RSS items and Azure region phrases are parsed', () => {
  const items = parseRssItems(`<?xml version="1.0"?><rss><channel><item>
    <title><![CDATA[Active issue in UK South &amp; UK West]]></title>
    <link>https://azure.status.microsoft/en-gb/status</link>
    <description>Impact in East Asia is not the only scope. UK South is affected.</description>
    <pubDate>Mon, 12 Oct 2026 09:00:00 Z</pubDate>
    <guid>https://example.test/azure-1</guid>
  </item></channel></rss>`);
  assert.equal(items.length, 1);
  assert.match(items[0].title, /UK South & UK West/);
  assert.deepEqual(extractAzureRegions(items[0].title), ['uksouth', 'ukwest']);
  const classified = classifyAzureRssItem(items[0]);
  assert.equal(classified.isGlobal, false);
  assert.equal(classified.regions.includes('uksouth'), true);
  assert.equal(classified.regions.includes('eastasia'), true);
});

test('Azure Service Health keeps UK South and drops subscription details', () => {
  const classified = classifyAzureServiceHealthEvent({
    name: 'TRACK-1',
    properties: {
      eventType: 'ServiceIssue',
      status: 'Active',
      level: 'Error',
      title: 'Virtual machines in UK South',
      summary: 'Investigation continues.',
      impactStartTime: '2026-10-12T08:00:00Z',
      lastUpdateTime: '2026-10-12T09:00:00Z',
      impact: [{ impactedService: 'Virtual Machines', impactedRegions: [{ impactedRegion: 'UK South' }] }]
    }
  });
  assert.equal(classified.regions.includes('uksouth'), true);
  assert.equal(JSON.stringify(classified).includes('subscription'), false);
});

test('AWS public items keep London and reject a US-only scope', () => {
  assert.deepEqual(extractAwsRegions('problem in eu-west-2 and us-east-1'), ['eu-west-2', 'us-east-1']);
  const london = classifyAwsRssItem({
    title: 'Service disruption: Increased Error Rates',
    description: 'The Europe (London) (eu-west-2) Region is affected.',
    guid: 'https://status.aws.amazon.com/#ec2-eu-west-2_123',
    pubDate: 'Mon, 12 Oct 2026 10:00:00 GMT'
  }, config.providers.aws);
  const usOnly = classifyAwsRssItem({
    title: 'Service disruption: Increased Error Rates',
    description: 'N. Virginia (us-east-1) only.',
    guid: 'https://status.aws.amazon.com/#ec2-us-east-1_456',
    pubDate: 'Mon, 12 Oct 2026 10:00:00 GMT'
  }, config.providers.aws);
  const route = classifyAwsRssItem({
    title: 'Informational message',
    description: 'Amazon Route 53 name servers are affected globally.',
    guid: 'https://status.aws.amazon.com/#amazon-route53_789',
    pubDate: 'Mon, 12 Oct 2026 10:00:00 GMT'
  }, config.providers.aws);
  const unspecified = classifyAwsRssItem({
    title: 'Informational message',
    description: 'An update is available.',
    guid: 'https://status.aws.amazon.com/#mystery-service_111',
    pubDate: 'Mon, 12 Oct 2026 10:00:00 GMT'
  }, config.providers.aws);
  assert.equal(decideInclusion(london, config.providers.aws, settings).included, true);
  assert.equal(decideInclusion(usOnly, config.providers.aws, settings).included, false);
  assert.equal(route.isGlobal, true);
  assert.equal(decideInclusion(route, config.providers.aws, settings).included, true);
  assert.equal(unspecified.isGlobal, false);
  assert.equal(decideInclusion(unspecified, config.providers.aws, settings).included, false);
});

test('Google Cloud uses structured locations and does not invent a global scope', () => {
  const london = classifyGcpIncident({
    id: 'abc',
    external_desc: 'Compute Engine issue',
    begin: '2026-10-12T09:00:00Z',
    modified: '2026-10-12T10:00:00Z',
    severity: 'medium',
    status_impact: 'SERVICE_DISRUPTION',
    currently_affected_locations: [{ id: 'europe-west2', title: 'London' }],
    affected_products: [{ title: 'Compute Engine', id: 'gce' }],
    updates: []
  }, now);
  const empty = classifyGcpIncident({
    id: 'def',
    external_desc: 'Customers may see errors',
    begin: '2026-10-12T09:00:00Z',
    modified: '2026-10-12T10:00:00Z',
    status_impact: 'SERVICE_DISRUPTION',
    updates: []
  }, now);
  const personalised = classifyGcpPersonalizedEvent({
    name: 'projects/example/locations/global/events/evt1',
    title: 'Packet loss',
    description: 'Investigation continues.',
    state: 'ACTIVE',
    detailedState: 'CONFIRMED',
    relevance: 'IMPACTED',
    startTime: '2026-10-12T09:00:00Z',
    updateTime: '2026-10-12T10:00:00Z',
    eventImpacts: [{ product: { productName: 'Compute Engine', id: 'gce' }, location: { locationName: 'europe-west2' } }]
  });
  assert.equal(decideInclusion(london, config.providers.gcp, settings).included, true);
  assert.equal(empty.isGlobal, false);
  assert.equal(decideInclusion(empty, config.providers.gcp, settings).included, false);
  assert.equal(decideInclusion(personalised, config.providers.gcp, settings).included, true);
});

test('Cisco keeps global and EU scope and drops an APAC-only maintenance', () => {
  const index = buildComponentIndex([
    { id: 'global', name: 'Umbrella Global', group: true },
    { id: 'api', name: 'API', group_id: 'global' },
    { id: 'asia', name: 'Umbrella Asia', group: true },
    { id: 'dns', name: 'DNS', group_id: 'asia' }
  ]);
  const globalIssue = classifyCiscoEvent({
    id: 'g1',
    name: 'Intermittent API failures',
    status: 'investigating',
    impact: 'major',
    started_at: '2026-10-12T11:00:00.000Z',
    updated_at: '2026-10-12T11:30:00.000Z',
    incident_updates: [{ created_at: '2026-10-12T11:30:00.000Z', body: 'Umbrella Global is affected.' }],
    components: [{ id: 'api', name: 'API' }]
  }, index, 'incident');
  const euMaint = classifyCiscoEvent({
    id: 'e1',
    name: 'Cisco Umbrella - API, Umbrella Global - EU App Discovery',
    status: 'scheduled',
    impact: 'maintenance',
    scheduled_for: '2026-10-17T16:00:00.000Z',
    scheduled_until: '2026-10-17T20:00:00.000Z',
    updated_at: '2026-10-12T09:00:00.000Z',
    incident_updates: [],
    components: [{ id: 'api', name: 'API' }]
  }, index, 'maintenance');
  const apac = classifyCiscoEvent({
    id: 'a1',
    name: 'Umbrella APAC DNS maintenance',
    status: 'scheduled',
    impact: 'maintenance',
    scheduled_for: '2026-10-14T00:00:00.000Z',
    scheduled_until: '2026-10-14T04:00:00.000Z',
    updated_at: '2026-10-12T09:00:00.000Z',
    incident_updates: [{ created_at: '2026-10-12T09:00:00.000Z', body: 'This window is limited to APAC.' }],
    components: [{ id: 'dns', name: 'DNS' }]
  }, index, 'maintenance');
  const mixed = ciscoSignals('Umbrella Global DNS issue also seen in Asia');
  assert.equal(decideInclusion(globalIssue, config.providers.ciscoUmbrella, settings).included, true);
  assert.equal(decideInclusion(euMaint, config.providers.ciscoUmbrella, settings).included, true);
  assert.equal(decideInclusion(apac, config.providers.ciscoUmbrella, settings).included, false);
  assert.equal(mixed.isGlobal, true);
  assert.equal(mixed.regions.includes('asia'), true);
});

test('Cloudflare uses component locations rather than title keywords alone', () => {
  const index = buildComponentIndex([
    { id: 'eu', name: 'Europe', group: true },
    { id: 'lhr', name: 'London, United Kingdom - (LHR)', group_id: 'eu' },
    { id: 'sin', name: 'Singapore - (SIN)', group_id: 'eu' },
    { id: 'platform', name: 'Cloudflare Sites and Services', group: true },
    { id: 'dns', name: 'Authoritative DNS', group_id: 'platform' }
  ]);
  const base = {
    status: 'scheduled',
    impact: 'maintenance',
    scheduled_for: '2026-10-13T15:00:00.000Z',
    scheduled_until: '2026-10-13T19:00:00.000Z',
    updated_at: '2026-10-12T09:00:00.000Z',
    incident_updates: []
  };
  const london = classifyCloudflareEvent({ ...base, id: 'lhr1', name: 'LHR on 2026-10-13', components: [{ id: 'lhr' }] }, index, 'maintenance', config.providers.cloudflare);
  const singapore = classifyCloudflareEvent({ ...base, id: 'sin1', name: 'SIN on 2026-10-13', components: [{ id: 'sin' }] }, index, 'maintenance', config.providers.cloudflare);
  const both = classifyCloudflareEvent({ ...base, id: 'both1', name: 'Multiple sites', components: [{ id: 'lhr' }, { id: 'sin' }] }, index, 'maintenance', config.providers.cloudflare);
  const dns = classifyCloudflareEvent({
    id: 'dns1',
    name: 'Authoritative DNS errors',
    status: 'investigating',
    impact: 'major',
    started_at: '2026-10-12T11:00:00.000Z',
    updated_at: '2026-10-12T11:10:00.000Z',
    incident_updates: [],
    components: [{ id: 'dns' }]
  }, index, 'incident', config.providers.cloudflare);
  const coloScoped = classifyCloudflareEvent({
    id: 'lax1',
    name: 'Elevated errors in Los Angeles',
    status: 'investigating',
    impact: 'minor',
    started_at: '2026-10-12T11:00:00.000Z',
    updated_at: '2026-10-12T11:10:00.000Z',
    incident_updates: [],
    components: [{ id: 'sin' }, { id: 'dns' }]
  }, index, 'incident', config.providers.cloudflare);
  assert.equal(decideInclusion(london, config.providers.cloudflare, settings).included, true);
  assert.equal(decideInclusion(singapore, config.providers.cloudflare, settings).included, false);
  assert.equal(decideInclusion(both, config.providers.cloudflare, settings).included, true);
  assert.equal(dns.isGlobal, true);
  assert.equal(decideInclusion(dns, config.providers.cloudflare, settings).included, true);
  assert.equal(coloScoped.isGlobal, false);
  assert.equal(decideInclusion(coloScoped, config.providers.cloudflare, settings).included, false);
  const china = classifyCloudflareEvent({
    id: 'cn1',
    name: 'Elevated Errors in China Network Colos',
    status: 'identified',
    impact: 'minor',
    started_at: '2026-10-12T11:00:00.000Z',
    updated_at: '2026-10-12T11:10:00.000Z',
    incident_updates: [],
    components: [{ id: 'china' }]
  }, buildComponentIndex([
    { id: 'platform', name: 'Cloudflare Sites and Services', group: true },
    { id: 'china', name: 'China Network', group_id: 'platform' }
  ]), 'incident', config.providers.cloudflare);
  assert.equal(china.isGlobal, false);
  assert.equal(decideInclusion(china, config.providers.cloudflare, settings).included, false);
});

test('Oracle keeps UK data centres and an explicit global event', () => {
  const london = classifyOracleRssItem({
    title: 'Networking | UK South (London) | cd35031e',
    description: 'Identified - customers in the UK South (London) region. Start Time : October 12, 2026 10:29 UTC',
    pubDate: 'Mon, 12 Oct 2026 11:00:00 UTC',
    link: 'https://ocistatus.oraclecloud.com/#/incidents/london',
    guid: 'london'
  });
  const newport = classifyOracleRssItem({
    title: 'Multiple Services | UK West (Newport) | be602230',
    description: 'Investigating - UK West (Newport).',
    pubDate: 'Mon, 12 Oct 2026 11:00:00 UTC',
    guid: 'newport'
  });
  const ashburn = classifyOracleRssItem({
    title: 'Networking | US East (Ashburn) | f4c0b86b',
    description: 'Identified - US East (Ashburn) only.',
    pubDate: 'Mon, 12 Oct 2026 11:00:00 UTC',
    guid: 'ashburn'
  });
  const globalIssue = classifyOracleRssItem({
    title: 'Oracle Cloud Infrastructure Compute | Multiple Regions | 68cc9191',
    description: 'Identified - caused by the global issue affecting several regions.',
    pubDate: 'Mon, 12 Oct 2026 11:00:00 UTC',
    guid: 'global'
  });
  const multiForeign = classifyOracleRssItem({
    title: 'Oracle Cloud Infrastructure Virtual Cloud Network (VCN) | Multiple Regions | 2e52437c',
    description: 'Identified - UAE Central (Abu Dhabi) and Spain Central (Madrid) only.',
    pubDate: 'Mon, 12 Oct 2026 11:00:00 UTC',
    guid: 'multi'
  });
  assert.equal(london.regions.includes('uk-london-1'), true);
  assert.equal(london.startedAt, '2026-10-12T10:29:00.000Z');
  assert.equal(decideInclusion(london, config.providers.oracle, settings).included, true);
  assert.equal(decideInclusion(newport, config.providers.oracle, settings).included, true);
  assert.equal(decideInclusion(newport, config.providers.oracle, settings).badges.includes('UK West (Newport)'), true);
  assert.equal(decideInclusion(ashburn, config.providers.oracle, settings).included, false);
  assert.equal(globalIssue.isGlobal, true);
  assert.equal(decideInclusion(globalIssue, config.providers.oracle, settings).included, true);
  assert.equal(multiForeign.isGlobal, false);
  assert.equal(decideInclusion(multiForeign, config.providers.oracle, settings).included, false);
  const degraded = classifyOracleHealthReport({
    regionHealthReports: [
      {
        regionName: 'UK South (London)',
        regionCanonicalName: 'uk-london-1',
        serviceHealthReports: [{ serviceName: 'Compute', serviceCanonicalName: 'compute', serviceStatus: 'DegradedPerformance' }]
      },
      {
        regionName: 'UK South(London)',
        regionCanonicalName: 'mc-uk-london-1',
        serviceHealthReports: [{ serviceName: 'Compute', serviceCanonicalName: 'compute', serviceStatus: 'DegradedPerformance' }]
      },
      {
        regionName: 'US East (Ashburn)',
        regionCanonicalName: 'us-ashburn-1',
        serviceHealthReports: [{ serviceName: 'Compute', serviceCanonicalName: 'compute', serviceStatus: 'ServiceDown' }]
      },
      {
        regionName: 'UK West (Newport)',
        regionCanonicalName: 'uk-cardiff-1',
        serviceHealthReports: [{ serviceName: 'Block Volumes', serviceCanonicalName: 'block', serviceStatus: 'NormalPerformance' }]
      }
    ]
  });
  assert.equal(degraded.length, 1);
  assert.equal(degraded[0].regions[0], 'uk-london-1');
  assert.equal(degraded[0].severity, 'degraded');
  assert.equal(decideInclusion(degraded[0], config.providers.oracle, settings).included, true);
});

test('GovWifi keeps the UK service', () => {
  const index = buildComponentIndex([
    { id: 'radius', name: 'RADIUS Authentication Service' }
  ]);
  const maintenance = classifyGovWifiEvent({
    id: 'maint-1',
    name: 'GovWifi Database Maintenance',
    status: 'scheduled',
    impact: 'maintenance',
    started_at: '2026-10-12T09:00:00.000Z',
    updated_at: '2026-10-12T09:00:00.000Z',
    scheduled_for: '2026-10-15T18:00:00.000Z',
    scheduled_until: '2026-10-15T19:00:00.000Z',
    components: [{ id: 'radius', name: 'RADIUS Authentication Service' }],
    incident_updates: [{ created_at: '2026-10-12T09:00:00.000Z', body: 'Database maintenance for the UK service.' }]
  }, index, 'maintenance');
  const decision = decideInclusion(maintenance, config.providers.govwifi, settings);
  assert.equal(decision.included, true);
  assert.equal(decision.badges.includes('UK'), true);
  assert.equal(maintenance.affectedServices.includes('RADIUS Authentication Service'), true);
});

test('Syntura drops staff fields and honours a later allow-list', () => {
  const item = classifySynturaItem({
    uuid: '11111111-1111-1111-1111-111111111111',
    published: true,
    title: 'Core maintenance <script>alert(1)</script>',
    startDate: '2026-10-15T19:00:00.000000Z',
    endDate: '2026-10-15T21:00:00.000000Z',
    content: '<p>No customer impact is expected.</p>',
    type: { name: 'Planned Works' },
    status: { name: 'Planned' },
    components: [{ title: 'Core Network' }],
    locations: [{ code: 'THN', name: 'Telehouse North' }],
    updates: [],
    times: { created: '2026-10-01T00:00:00.000000Z', updated: '2026-10-01T00:00:00.000000Z' },
    adminuser: { firstName: 'Hidden', lastName: 'Person', md5: 'secret' }
  }, now);
  assert.equal(JSON.stringify(item).includes('Hidden'), false);
  assert.equal(JSON.stringify(item).includes('secret'), false);
  assert.equal(item.title.includes('script'), false);
  const open = decideInclusion(item, config.providers.syntura, settings);
  assert.equal(open.included, true);
  const restricted = decideInclusion(item, {
    ...config.providers.syntura,
    allowedLocations: ['LD8'],
    includeWhenUnconfigured: true
  }, settings);
  assert.equal(restricted.included, false);
});

test('Check Point advisories keep a CVE for 30 days and a failed read does not drop it', () => {
  const now = new Date('2026-10-15T12:00:00.000Z');
  const recent = classifyCheckpointAdvisory({
    id: 194,
    cvss: 9.8,
    cpSeverity: 'Critical',
    summary: 'Directory traversal on Management Server',
    url: 'https://support.checkpoint.com/results/sk/sk1000171',
    published: Date.parse('2026-09-22T08:32:28.000Z'),
    enable: true,
    cveId: 'CVE-2026-93616'
  });
  assert.equal(recent.source, 'checkpoint');
  assert.equal(recent.severity, 'critical');
  assert.equal(recent.publishedAt, '2026-09-22T08:32:28.000Z');
  assert.equal(recent.url, 'https://support.checkpoint.com/results/sk/sk1000171');
  const older = { ...recent, id: 'checkpoint:old', publishedAt: '2026-08-01T00:00:00.000Z', cves: ['CVE-2026-1'], title: 'CVE-2026-1' };
  const kept = retainCheckpointAdvisories([], [recent, older], { now, retentionDays: 30 });
  assert.deepEqual(kept.map((item) => item.id), ['checkpoint:194']);
  const afterFailure = retainCheckpointAdvisories([], kept, { now, retentionDays: 30 });
  assert.deepEqual(afterFailure.map((item) => item.id), ['checkpoint:194']);
  assert.equal(classifyCheckpointAdvisory({ id: 1, cveId: '', published: now.getTime(), enable: true }), null);
  assert.equal(classifyCheckpointAdvisory({ id: 2, cveId: 'CVE-2026-2', published: now.getTime(), enable: false, cpSeverity: 'High' }), null);
});

test('a browser refresh keeps Check Point advisories from the snapshot', async () => {
  const calls = [];
  const http = {
    async text(url) {
      calls.push(url);
      throw new Error('Cisco was disabled');
    },
    async json(url) {
      calls.push(url);
      throw new Error('The browser must not request Check Point');
    }
  };
  const previous = {
    mock: false,
    advisories: [{
      id: 'checkpoint:194',
      source: 'checkpoint',
      title: 'CVE-2026-93616',
      url: 'https://support.checkpoint.com/results/sk/sk1000171',
      cves: ['CVE-2026-93616'],
      severity: 'critical',
      publishedAt: '2026-09-22T08:32:28.000Z',
      summary: 'Directory traversal on Management Server'
    }],
    checkpointFeed: {
      sourceLabel: 'Check Point advisories',
      lastSuccess: '2026-10-15T11:00:00.000Z',
      stale: false,
      error: null,
      hasCache: true,
      shownCount: 1,
      retentionDays: 30
    }
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: true, retentionDays: 30 }
      }
    },
    previous,
    now: new Date('2026-10-15T12:00:00.000Z'),
    http,
    readCheckpoint: false,
    log: () => {}
  });
  assert.deepEqual(calls, []);
  assert.equal(status.advisories.length, 1);
  assert.equal(status.advisories[0].title, 'CVE-2026-93616');
  assert.equal(status.checkpointFeed.lastSuccess, '2026-10-15T11:00:00.000Z');
  assert.equal(status.checkpointFeed.stale, false);
});

test('the collection job reads Check Point JSON and drops advisories outside 30 days', async () => {
  const now = new Date('2026-10-15T12:00:00.000Z');
  const http = {
    async text() {
      throw new Error('Cisco was disabled');
    },
    async json() {
      return [
        {
          id: 194,
          cpSeverity: 'Critical',
          summary: 'Directory traversal on Management Server',
          url: 'https://support.checkpoint.com/results/sk/sk1000171',
          published: Date.parse('2026-09-22T08:32:28.000Z'),
          enable: true,
          cveId: 'CVE-2026-93616'
        },
        {
          id: 10,
          cpSeverity: 'Low',
          summary: 'Old advisory',
          url: 'https://support.checkpoint.com/results/sk/sk1',
          published: Date.parse('2026-08-01T00:00:00.000Z'),
          enable: true,
          cveId: 'CVE-2026-100'
        }
      ];
    }
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/checkpoint' }
      }
    },
    now,
    http,
    readCheckpoint: true,
    log: () => {}
  });
  assert.equal(status.advisories.length, 1);
  assert.equal(status.advisories[0].cves[0], 'CVE-2026-93616');
  assert.equal(status.checkpointFeed.stale, false);
  assert.equal(status.checkpointFeed.rawCount, 2);
  assert.equal(status.checkpointFeed.shownCount, 1);
  assert.equal(status.events.length, 0);
});

function nvdEntry({ id, published, description, severity, severityV40, url, tags, extraRefs, cpes }) {
  const metrics = {};
  if (severityV40) metrics.cvssMetricV40 = [{ type: 'Primary', cvssData: { baseSeverity: severityV40 } }];
  if (severity) metrics.cvssMetricV31 = [{ type: 'Secondary', cvssData: { baseSeverity: severity } }, { type: 'Primary', cvssData: { baseSeverity: severity } }];
  const references = [];
  if (url) references.push({ url, tags: tags || ['Vendor Advisory'] });
  for (const ref of extraRefs || []) references.push(ref);
  return {
    cve: {
      id,
      published,
      descriptions: [
        { lang: 'es', value: 'otro producto' },
        { lang: 'en', value: description }
      ],
      metrics,
      references,
      configurations: cpes ? [{ nodes: [{ cpeMatch: cpes.map((criteria) => ({ criteria })) }] }] : []
    }
  };
}

test('NetScaler advisories keep ADC and Gateway CVEs and drop other Citrix products', () => {
  const now = new Date('2026-10-15T12:00:00.000Z');
  const adc = classifyCitrixAdvisory(nvdEntry({
    id: 'CVE-2026-88771',
    published: '2026-09-27T17:16:56.000',
    description: 'Citrix NetScaler ADC and Citrix NetScaler Gateway allow remote code execution.',
    severity: 'HIGH',
    severityV40: 'CRITICAL',
    url: 'javascript:alert(1)',
    extraRefs: [
      { url: 'https://support.citrix.com/article/CTX697096', tags: ['Vendor Advisory'] },
      { url: 'https://example.test/not-advisory', tags: ['Third Party Advisory'] }
    ]
  }));
  assert.equal(adc.source, 'citrix');
  assert.equal(adc.id, 'citrix:CVE-2026-88771');
  assert.equal(adc.title, 'CVE-2026-88771');
  assert.equal(adc.publishedAt, '2026-09-27T17:16:56.000Z');
  assert.equal(adc.severity, 'critical');
  assert.equal(adc.url, 'https://support.citrix.com/article/CTX697096');
  assert.equal(adc.summary.includes('NetScaler ADC'), true);
  const gateway = classifyCitrixAdvisory(nvdEntry({
    id: 'CVE-2026-120868',
    published: '2026-10-10T12:16:00.000Z',
    description: 'Citrix NetScaler Gateway is vulnerable.',
    cpes: ['cpe:2.3:a:citrix:netscaler_gateway:14.1:*:*:*:*:*:*:*']
  }));
  assert.equal(gateway.url, 'https://nvd.nist.gov/vuln/detail/CVE-2026-120868');
  const firmware = classifyCitrixAdvisory(nvdEntry({
    id: 'CVE-2026-200001',
    published: '2026-10-01T00:00:00.000Z',
    description: 'A vulnerability.',
    cpes: ['cpe:2.3:a:citrix:netscaler_application_delivery_controller_firmware:13.1:*:*:*:*:*:*:*']
  }));
  assert.equal(firmware.cves[0], 'CVE-2026-200001');
  assert.equal(classifyCitrixAdvisory(nvdEntry({
    id: 'CVE-2026-200002',
    published: '2026-10-01T00:00:00.000Z',
    description: 'A vulnerability in Citrix NetScaler Console.'
  })), null);
  assert.equal(classifyCitrixAdvisory(nvdEntry({
    id: 'CVE-2026-200003',
    published: '2026-10-01T00:00:00.000Z',
    description: 'Citrix XenServer is vulnerable.'
  })), null);
  assert.equal(isNetScalerAdcOrGateway({ description: 'Citrix NetScaler ADC and NetScaler Console' }), true);
  const bundled = bundleCitrixAdvisories([
    adc,
    classifyCitrixAdvisory(nvdEntry({
      id: 'CVE-2026-88772',
      published: '2026-09-27T18:00:00.000Z',
      description: 'Citrix NetScaler ADC is vulnerable.',
      severity: 'HIGH',
      url: 'https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697096'
    })),
    classifyCitrixAdvisory(nvdEntry({
      id: 'CVE-2026-300010',
      published: '2026-10-02T00:00:00.000Z',
      description: 'Citrix NetScaler ADC is vulnerable.',
      severity: 'LOW',
      url: 'https://support.citrix.com/article/CTX700001'
    })),
    gateway
  ]);
  const bulletin = bundled.find((item) => item.id === 'citrix:CTX697096');
  assert.equal(bulletin.title, 'CTX697096');
  assert.equal(bulletin.severity, 'critical');
  assert.deepEqual(bulletin.cves, ['CVE-2026-88771', 'CVE-2026-88772']);
  assert.equal(bulletin.summary, '');
  assert.equal(bundled.some((item) => item.id === 'citrix:CTX700001'), true);
  assert.equal(bundled.some((item) => item.id === 'citrix:CVE-2026-120868'), true);
  const older = { ...adc, id: 'citrix:old', publishedAt: '2026-08-01T00:00:00.000Z' };
  const kept = retainCitrixAdvisories([gateway], [adc, older], { now, retentionDays: 30 });
  assert.deepEqual(kept.map((item) => item.id), ['citrix:CVE-2026-120868', 'citrix:CVE-2026-88771']);
  assert.deepEqual(retainCitrixAdvisories([], kept, { now, retentionDays: 30 }).map((item) => item.id), ['citrix:CVE-2026-120868', 'citrix:CVE-2026-88771']);
});

test('F5 advisories keep BIG-IP CVEs and drop NGINX-only and F5OS-only items', () => {
  const moduleHit = classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-94127',
    published: '2026-09-20T00:00:00.000',
    description: 'A vulnerability in BIG-IP APM.',
    severity: 'CRITICAL',
    url: 'https://my.f5.com/manage/s/article/K000163940'
  }));
  assert.equal(moduleHit.source, 'f5');
  assert.equal(moduleHit.severity, 'critical');
  assert.equal(moduleHit.url, 'https://my.f5.com/manage/s/article/K000163940');
  assert.equal(moduleHit.publishedAt, '2026-09-20T00:00:00.000Z');
  const allModules = classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-300001',
    published: '2026-10-02T00:00:00.000Z',
    description: 'BIG-IP (all modules) is affected. NGINX is also named.',
    cpes: ['cpe:2.3:a:f5:big-ip:17.1:*:*:*:*:*:*:*']
  }));
  assert.equal(allModules.id, 'f5:CVE-2026-300001');
  const thirdPartyOnBigIp = classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-300002',
    published: '2026-10-02T00:00:00.000Z',
    description: 'A Java flaw in the BIG-IP Configuration utility.'
  }));
  assert.equal(thirdPartyOnBigIp.title, 'CVE-2026-300002');
  assert.equal(classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-300003',
    published: '2026-10-02T00:00:00.000Z',
    description: 'NGINX Plus is vulnerable.'
  })), null);
  assert.equal(classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-300004',
    published: '2026-10-02T00:00:00.000Z',
    description: 'F5OS is vulnerable.'
  })), null);
  assert.equal(classifyF5Advisory(nvdEntry({
    id: 'CVE-2026-300005',
    published: '2026-10-02T00:00:00.000Z',
    description: 'This issue affects NGINX. It does not affect BIG-IP.'
  })), null);
  assert.equal(isBigIpLoadBalancer({
    description: 'A vulnerability.',
    cpes: 'cpe:2.3:a:f5:big-ip:16.1:*:*:*:*:*:*:*'
  }), true);
  const kept = retainF5Advisories([allModules], [moduleHit, { ...moduleHit, id: 'f5:old', publishedAt: '2026-08-01T00:00:00.000Z' }], {
    now: new Date('2026-10-15T12:00:00.000Z'),
    retentionDays: 30
  });
  assert.deepEqual(kept.map((item) => item.id), ['f5:CVE-2026-300001', 'f5:CVE-2026-94127']);
});

test('a browser refresh keeps NetScaler and F5 advisories from the snapshot', async () => {
  const calls = [];
  const http = {
    async text(url) {
      calls.push(url);
      throw new Error('Cisco was disabled');
    },
    async json(url) {
      calls.push(url);
      throw new Error('The browser must not request NVD');
    }
  };
  const citrix = {
    id: 'citrix:CVE-2026-88771',
    source: 'citrix',
    title: 'CVE-2026-88771',
    url: 'https://support.citrix.com/article/CTX697096',
    cves: ['CVE-2026-88771'],
    severity: 'critical',
    publishedAt: '2026-09-27T17:16:56.000Z',
    summary: 'Citrix NetScaler ADC'
  };
  const f5 = {
    id: 'f5:CVE-2026-94127',
    source: 'f5',
    title: 'CVE-2026-94127',
    url: 'https://my.f5.com/manage/s/article/K000163940',
    cves: ['CVE-2026-94127'],
    severity: 'critical',
    publishedAt: '2026-09-20T00:00:00.000Z',
    summary: 'BIG-IP APM'
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/nvd' },
        f5: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/nvd' }
      }
    },
    previous: {
      mock: false,
      advisories: [citrix, f5],
      citrixFeed: {
        sourceLabel: 'NetScaler advisories',
        lastSuccess: '2026-10-15T11:00:00.000Z',
        stale: false,
        error: null,
        hasCache: true,
        shownCount: 1,
        retentionDays: 30
      },
      f5Feed: {
        sourceLabel: 'F5 BIG-IP advisories',
        lastSuccess: '2026-10-15T11:00:00.000Z',
        stale: false,
        error: null,
        hasCache: true,
        shownCount: 1,
        retentionDays: 30
      }
    },
    now: new Date('2026-10-15T12:00:00.000Z'),
    http,
    readCitrix: false,
    readF5: false,
    log: () => {}
  });
  assert.deepEqual(calls, []);
  assert.deepEqual(status.advisories.map((item) => item.id), ['citrix:CVE-2026-88771', 'f5:CVE-2026-94127']);
  assert.equal(status.citrixFeed.stale, false);
  assert.equal(status.citrixFeed.lastSuccess, '2026-10-15T11:00:00.000Z');
  assert.equal(status.f5Feed.stale, false);
});

test('the collection job reads NVD for NetScaler and F5 and drops items outside the product and the 30 days', async () => {
  const now = new Date('2026-10-15T12:00:00.000Z');
  const calls = [];
  const http = {
    async text() {
      throw new Error('Cisco was disabled');
    },
    async json(url) {
      calls.push(url);
      const keyword = new URL(url).searchParams.get('keywordSearch');
      if (keyword === 'NetScaler') {
        return {
          totalResults: 3,
          vulnerabilities: [
            nvdEntry({
              id: 'CVE-2026-88771',
              published: '2026-09-27T17:16:56.000',
              description: 'Citrix NetScaler ADC and Citrix NetScaler Gateway allow remote code execution.',
              severity: 'CRITICAL',
              url: 'https://support.citrix.com/article/CTX697096'
            }),
            nvdEntry({
              id: 'CVE-2026-200002',
              published: '2026-10-01T00:00:00.000Z',
              description: 'A vulnerability in Citrix NetScaler Console.'
            }),
            nvdEntry({
              id: 'CVE-2026-100',
              published: '2026-08-01T00:00:00.000Z',
              description: 'Citrix NetScaler ADC old advisory.'
            })
          ]
        };
      }
      if (keyword === 'BIG-IP') {
        return {
          totalResults: 2,
          vulnerabilities: [
            nvdEntry({
              id: 'CVE-2026-94127',
              published: '2026-09-20T00:00:00.000',
              description: 'A vulnerability in BIG-IP APM.',
              severity: 'HIGH',
              url: 'https://my.f5.com/manage/s/article/K000163940'
            }),
            nvdEntry({
              id: 'CVE-2026-300003',
              published: '2026-10-02T00:00:00.000Z',
              description: 'NGINX Plus is vulnerable.'
            })
          ]
        };
      }
      throw new Error(`unexpected advisory url ${url}`);
    }
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/nvd' },
        f5: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/nvd' }
      }
    },
    now,
    http,
    readCitrix: true,
    readF5: true,
    log: () => {}
  });
  assert.equal(calls.length, 2);
  assert.equal(calls.filter((url) => url.includes('keywordSearch=NetScaler') && url.includes('pubStartDate=2026-09-15')).length, 1);
  assert.equal(calls.filter((url) => url.includes('keywordSearch=BIG-IP')).length, 1);
  assert.deepEqual(status.advisories.map((item) => item.id), ['citrix:CTX697096', 'f5:CVE-2026-94127']);
  assert.deepEqual(status.advisories[0].cves, ['CVE-2026-88771']);
  assert.equal(status.advisories[0].publishedAt, '2026-09-27T17:16:56.000Z');
  assert.equal(status.citrixFeed.stale, false);
  assert.equal(status.citrixFeed.rawCount, 3);
  assert.equal(status.citrixFeed.shownCount, 1);
  assert.equal(status.f5Feed.rawCount, 2);
  assert.equal(status.f5Feed.shownCount, 1);
  assert.equal(status.events.length, 0);
});

test('a failed NetScaler read keeps the previous advisory', async () => {
  const previousItem = {
    id: 'citrix:CVE-2026-88771',
    source: 'citrix',
    title: 'CVE-2026-88771',
    url: 'https://support.citrix.com/article/CTX697096',
    cves: ['CVE-2026-88771'],
    severity: 'critical',
    publishedAt: '2026-09-27T17:16:56.000Z',
    summary: 'Citrix NetScaler ADC'
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: true, retentionDays: 30, feedUrl: 'https://example.test/nvd' },
        f5: { enabled: false }
      }
    },
    previous: {
      mock: false,
      advisories: [previousItem],
      citrixFeed: {
        sourceLabel: 'NetScaler advisories',
        lastSuccess: '2026-10-15T11:00:00.000Z',
        stale: false,
        hasCache: true,
        rawCount: 4,
        shownCount: 1,
        retentionDays: 30
      }
    },
    now: new Date('2026-10-15T12:00:00.000Z'),
    http: {
      async text() {
        throw new Error('Cisco was disabled');
      },
      async json() {
        throw new Error('NetScaler advisories failed with HTTP 503');
      }
    },
    readCitrix: true,
    log: () => {}
  });
  assert.equal(status.advisories.length, 1);
  assert.equal(status.advisories[0].id, 'citrix:CVE-2026-88771');
  assert.equal(status.citrixFeed.stale, true);
  assert.equal(status.citrixFeed.lastSuccess, '2026-10-15T11:00:00.000Z');
  assert.equal(status.citrixFeed.rawCount, 4);
  assert.equal(status.f5Feed, null);
});

test('NVD retrieval reads a second page', async () => {
  const calls = [];
  const http = {
    async json(url) {
      calls.push(url);
      const start = Number(new URL(url).searchParams.get('startIndex') || 0);
      if (start === 0) {
        return {
          totalResults: 2,
          vulnerabilities: [nvdEntry({
            id: 'CVE-2026-88771',
            published: '2026-09-27T17:16:56.000Z',
            description: 'Citrix NetScaler ADC is vulnerable.'
          })]
        };
      }
      return {
        totalResults: 2,
        vulnerabilities: [nvdEntry({
          id: 'CVE-2026-88772',
          published: '2026-09-26T17:16:56.000Z',
          description: 'Citrix NetScaler Gateway is vulnerable.'
        })]
      };
    }
  };
  const result = await retrieveCitrixAdvisories({
    http,
    feedUrl: 'https://example.test/nvd',
    now: new Date('2026-10-15T12:00:00.000Z'),
    retentionDays: 30
  });
  assert.equal(calls.length, 2);
  assert.equal(new URL(calls[1]).searchParams.get('startIndex'), '1');
  assert.deepEqual(result.advisories.map((item) => item.id), ['citrix:CVE-2026-88771', 'citrix:CVE-2026-88772']);
  await assert.rejects(
    () => retrieveCitrixAdvisories({
      http: { async json() { return []; } },
      feedUrl: 'https://example.test/nvd',
      now: new Date('2026-10-15T12:00:00.000Z'),
      retentionDays: 30
    }),
    /malformed JSON/
  );
});

const NASSTAR_PAGE = `
<div id="CurrentStatusDisplayText">All systems working normally</div>
<h5 class="card-title d-none d-md-table-cell">Cloud</h5>
<table>
<tr class="notfirstservicerow align-top" id="Email">
<td class="service servicename">Email</td>
<td class="service serviceicon"><svg class="bi bi-check-circle-fill"></svg></td>
<td class="service serviceheadline">No service issues for &gt; 1 year.</td>
</tr>
</table>
<h5 class="card-title d-none d-md-table-cell">Connectivity</h5>
<tr class="notfirstservicerow align-top" id="Broadband">
<td class="service servicename">Broadband</td>
<td class="service serviceicon">
<a class="iconforincident" title="<strong>Broadband</strong> (Planned Maintenance)<div id=closehint>Click anywhere to close.</div>" data-content="<em><div class=incident>Overnight router work.</div><ol><li>20 Nov 2026 at 01:00 - Window opens.</li><li>20 Nov 2026 at 04:00 - Window closes.</li></ol></em>">
<svg class="bi bi-wrench"></svg>
</a>
</td>
<td class="service serviceheadline">Planned Maintenance</td>
</tr>
<h5 class="card-title d-none d-md-table-cell">Service</h5>
<tr class="notfirstservicerow align-top" id="Sentinel">
<td class="service servicename">Sentinel</td>
<td class="service serviceicon">
<a class="iconforincident" id="idOutage_0" title="<strong>Sentinel</strong> (Service Outage)<div id=closehint>Click anywhere to close.</div>" data-content="<em><div class=incident><em>CS00418599 - PHP Group: Vulnerabilities in PHP</em> - We would like to share an update on our work to restore Sentinel.</div><ol><li>22 Oct 2026 at 07:45 - <strong>Incident raised</strong></li><li id=inc1>23 Oct 2026 at 17:00 - See <a href="https://www.ncsc.gov.uk/news/critical-security-issue-affecting-php">the NCSC notice</a>.</li><li id=inc2>26 Oct 2026 at 11:02 - This incident is now resolved.</li><li id=inc3>16 Nov 2026 at 17:20 - We would like to share an update on our work to restore Sentinel.</li><li id=updatecircleitem><div class=separator>Next update due</div><div class=incident>30 Nov 2026 at 17:00</div></li></ol></em>">
<svg class="bi bi-exclamation-square-fill"></svg>
</a>
</td>
<td class="service serviceheadline">Service Outage</td>
</tr>
<tr class="notfirstservicerow align-top" id="Portal">
<td class="service servicename">Portal</td>
<td class="service serviceicon"><svg class="bi bi-exclamation-triangle-fill"></svg></td>
<td class="service serviceheadline">Service Slow</td>
</tr>
<tr class="notfirstservicerow align-top" id="WebMail">
<td class="service servicename">Web Mail</td>
<td class="service serviceicon">
<a class="iconforincident" title="Web Mail (Resolved)" data-content="<em><div class=incident>Web mail is restored.</div><ol><li>1 Nov 2026 at 09:00 - This incident is now resolved.</li></ol></em>">
<svg class="bi bi-check-circle-fill"></svg>
</a>
</td>
<td class="service serviceheadline">Resolved</td>
</tr>
<tr class="notfirstservicerow align-top" id="INTERNAL_Secret">
<td class="service servicename">Staff only</td>
<td class="service serviceicon"><svg class="bi bi-exclamation-square-fill"></svg></td>
<td class="service serviceheadline">Service Outage</td>
</tr>
`;

test('Nasstar keeps the open Sentinel outage and the same allow-list rules as Syntura', () => {
  const viewedAt = new Date('2026-11-19T12:00:00.000Z');
  assert.equal(parseNasstarTimestamp('22 Oct 2026 at 07:45'), '2026-10-22T06:45:00.000Z');
  assert.equal(parseNasstarTimestamp('16 Nov 2026 at 17:20'), '2026-11-16T17:20:00.000Z');
  assert.equal(parseNasstarTimestamp('16 Jul 2026 at 17:20'), '2026-07-16T16:20:00.000Z');
  const events = classifyNasstarPage(NASSTAR_PAGE, viewedAt);
  const byService = Object.fromEntries(events.map((item) => [item.affectedServices[0], item]));
  assert.equal(byService.Email, undefined);
  assert.equal(JSON.stringify(events).includes('Staff only'), false);
  assert.equal(byService.Sentinel.id, 'nasstar-CS00418599');
  assert.equal(byService.Sentinel.severity, 'major');
  assert.equal(byService.Sentinel.status, 'investigating');
  assert.equal(byService.Sentinel.eventType, 'incident');
  assert.equal(byService.Sentinel.isGlobal, false);
  assert.deepEqual(byService.Sentinel.locations, []);
  assert.equal(byService.Sentinel.startedAt, '2026-10-22T06:45:00.000Z');
  assert.equal(byService.Sentinel.updatedAt, '2026-11-16T17:20:00.000Z');
  assert.equal(byService.Sentinel.endedAt, null);
  assert.match(byService.Sentinel.title, /Sentinel: CS00418599 - PHP Group: Vulnerabilities in PHP/);
  assert.match(byService.Sentinel.summary, /restore Sentinel/);
  assert.equal(/now resolved/i.test(byService.Sentinel.summary), false);
  assert.equal(byService.Sentinel.sourceUrl, 'http://status.nasstar.com/');
  assert.equal(byService.Broadband.eventType, 'maintenance');
  assert.equal(byService.Broadband.status, 'scheduled');
  assert.equal(byService.Broadband.scheduledFor, '2026-11-20T01:00:00.000Z');
  assert.equal(byService.Broadband.scheduledUntil, '2026-11-20T04:00:00.000Z');
  assert.equal(byService.Portal.severity, 'degraded');
  assert.equal(byService['Web Mail'].status, 'resolved');
  const nasstarSettings = { ...settings, now: viewedAt };
  const sentinel = decideInclusion(byService.Sentinel, config.providers.nasstar, nasstarSettings);
  assert.equal(sentinel.included, true);
  assert.equal(sentinel.badges.includes('Allow-list not set'), true);
  const named = decideInclusion(byService.Sentinel, {
    ...config.providers.nasstar,
    allowedServices: ['Sentinel']
  }, nasstarSettings);
  assert.equal(named.included, true);
  assert.equal(named.badges.includes('Sentinel'), true);
  const otherService = decideInclusion(byService.Sentinel, {
    ...config.providers.nasstar,
    allowedServices: ['Email']
  }, nasstarSettings);
  assert.equal(otherService.included, false);
  const oldResolved = decideInclusion(byService['Web Mail'], config.providers.nasstar, nasstarSettings);
  assert.equal(oldResolved.included, false);
  assert.match(oldResolved.inclusionReason, /retention/i);
});

test('a failed Nasstar read keeps the saved incident', async () => {
  const previous = {
    mock: false,
    events: [{ id: 'nasstar-CS00418599', sourceProvider: 'nasstar', included: true, title: 'Sentinel' }],
    providers: {
      nasstar: { hasCache: true, lastSuccess: '2026-11-19T11:00:00.000Z', sourceLabel: 'Nasstar status', rawCount: 1 }
    }
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: { nasstar: config.providers.nasstar },
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: false },
        f5: { enabled: false }
      }
    },
    previous,
    now,
    http: {
      async text() {
        throw new Error('Nasstar status cannot be read from this browser');
      }
    }
  });
  assert.equal(status.events.some((event) => event.id === 'nasstar-CS00418599'), true);
  assert.equal(status.providers.nasstar.stale, true);
  assert.match(status.providers.nasstar.error, /cannot be read from this browser/);
  await assert.rejects(
    () => retrieveNasstar({
      http: { async text() { return '<html>All systems working normally</html>'; } },
      providerConfig: {},
      now
    }),
    /unexpected payload/
  );
});

test('a browser refresh keeps the published Nasstar card when the collector drops it', async () => {
  const sentinel = {
    id: 'nasstar-CS00418599',
    sourceProvider: 'nasstar',
    included: true,
    title: 'Sentinel: CS00418599 - PHP Group: Vulnerabilities in PHP',
    eventType: 'incident',
    status: 'investigating',
    severity: 'major'
  };
  const published = {
    mock: false,
    providers: {
      nasstar: {
        id: 'nasstar',
        name: 'Nasstar',
        sourceLabel: 'Nasstar status',
        hasCache: true,
        stale: false,
        error: null,
        lastSuccess: '2026-11-19T12:15:43.342Z'
      }
    },
    events: [sentinel]
  };
  const dropped = restorePublishedProviders({
    mock: false,
    providers: { azure: { id: 'azure', name: 'Microsoft Azure', hasCache: true, stale: false } },
    events: [{ id: 'azure-1', sourceProvider: 'azure', included: true }]
  }, published, ['nasstar']);
  assert.equal(dropped.providers.nasstar.name, 'Nasstar');
  assert.equal(dropped.providers.azure.name, 'Microsoft Azure');
  assert.equal(dropped.events.some((event) => event.id === 'nasstar-CS00418599'), true);
  assert.equal(dropped.events.some((event) => event.id === 'azure-1'), true);
  const cleared = restorePublishedProviders({
    mock: false,
    providers: {
      nasstar: { id: 'nasstar', name: 'Nasstar', hasCache: true, stale: false, lastSuccess: '2026-11-19T12:20:00.000Z', includedCount: 0 }
    },
    events: []
  }, published, ['nasstar']);
  assert.equal(cleared.providers.nasstar.lastSuccess, '2026-11-19T12:15:43.342Z');
  assert.equal(cleared.events[0].id, 'nasstar-CS00418599');

  let calls = 0;
  const status = await collectStatus({
    inBrowser: true,
    config: {
      ...config,
      providers: { nasstar: config.providers.nasstar },
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: false },
        f5: { enabled: false }
      }
    },
    previous: published,
    now,
    http: {
      async text() {
        calls += 1;
        return '<html>All systems working normally</html>';
      }
    }
  });
  assert.equal(calls, 0);
  assert.equal(status.providers.nasstar.stale, false);
  assert.equal(status.providers.nasstar.error, null);
  assert.equal(status.events.some((event) => event.id === 'nasstar-CS00418599' && event.included), true);
});

test('recommended builds come from the vendor pages and a browser refresh keeps them', async () => {
  assert.equal(parseRecommendedAsaRelease('<p><strong>9.24.10</strong> (recommended)</p><p><strong>9.24.15</strong> (recommended)</p>', '9.24'), '9.24.15');
  assert.equal(parseAsaFirstFixed('<table><tr><th>Cisco Secure Firewall ASA Software Release</th><th>First Fixed Release</th></tr><tr><td>9.22</td><td>9.22.3.50</td></tr><tr><td>9.24</td><td>9.24.10.3</td></tr></table>', '9.24'), '9.24.10.3');
  assert.equal(parseCoverageAdvisory('For the most complete fix coverage, see <a href="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-example#fs">the advisory</a>.'), 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-example');
  assert.deepEqual(parseCheckpointTakes('Take 17 - Initial Adoption Take 14 - Wide Adoption'), [
    { take: 17, adoption: 'Initial Adoption' },
    { take: 14, adoption: 'Wide Adoption' }
  ]);
  assert.deepEqual(parseCheckpointTakeCves('<h2>Take 17</h2><p>Resolved CVE-2026-43499</p><h2>Take 14</h2><p>Resolved CVE-2026-109618</p>'), [
    { take: 17, cves: ['CVE-2026-43499'] },
    { take: 14, cves: ['CVE-2026-109618'] }
  ]);

  const calls = [];
  const http = {
    async text(url) {
      calls.push(url);
      if (url.includes('asarn924')) return '<p><strong>9.24.15</strong> (recommended)</p><p>9.24.10 (recommended)</p>';
      if (url.endsWith('.xml')) {
        return `<?xml version="1.0"?><rss><channel>
          <item><title>Adaptive Security Appliance VPN Web Server Remote Code Execution</title><link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-rce</link><pubDate>Wed, 16 Dec 2026 16:00:00 GMT</pubDate></item>
          <item><title>Adaptive Security Appliance SSL VPN Vulnerabilities</title><link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ssl</link><pubDate>Wed, 16 Dec 2026 16:00:00 GMT</pubDate></item>
        </channel></rss>`;
      }
      if (url.endsWith('cisco-sa-rce')) return '<p>CVE-2026-131524</p><p>For the most complete fix coverage, see <a href="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ssl#fs">SSL VPN</a>.</p>';
      if (url.endsWith('cisco-sa-ssl')) return '<p>CVE-2026-131525 CVE-2026-131529</p><table><tr><th>Cisco Secure Firewall ASA Software Release</th><th>First Fixed Release</th></tr><tr><td>9.24</td><td>9.24.10.3</td></tr></table>';
      if (url.endsWith('Downloads.html')) return 'Take 17 - Initial Adoption Take 14 - Wide Adoption';
      if (url.endsWith('All_Resolved_Issues.html')) return '<h2>Take 17</h2><p>Resolved CVE-2026-43499 and CVE-2026-146477</p><h2>Take 14</h2><p>Resolved CVE-2026-109618</p>';
      throw new Error(`unexpected ${url}`);
    }
  };
  const status = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: {
        cisco: { enabled: false },
        checkpoint: { enabled: false },
        citrix: { enabled: false },
        f5: { enabled: false }
      }
    },
    now: new Date('2026-12-17T12:00:00.000Z'),
    http,
    readBuilds: true,
    readCheckpoint: false,
    readCitrix: false,
    readF5: false,
    log: () => {}
  });
  assert.equal(status.builds[0].id, 'cisco-asav');
  assert.equal(status.builds[0].recommended, '9.24.15');
  assert.equal(status.builds[0].clearFrom, '9.24.10.3');
  assert.equal(status.builds[0].url, 'https://sec.cloudapps.cisco.com/security/center/softwarechecker.x?platformCode=277511&productSelected=ASA&selectedMethod=A&captchaPage=true&versionNamesSelected=9.24.10&advisoryType=0#~onStep3');
  assert.match(status.builds[0].note, /CVE-2026-131524/);
  assert.match(status.builds[0].note, /CVE-2026-131525/);
  assert.equal(status.builds[1].recommended, 'R82.20 Take 17');
  assert.equal(status.builds[1].clearFrom, 'Take 17');
  assert.equal(status.builds[1].note, '');
  assert.equal(status.buildsFeed.stale, false);

  let browserCalls = 0;
  const kept = await collectStatus({
    inBrowser: true,
    config: {
      ...config,
      providers: {},
      advisories: { cisco: { enabled: false }, checkpoint: { enabled: false }, citrix: { enabled: false }, f5: { enabled: false } }
    },
    previous: status,
    now: new Date('2026-12-17T12:05:00.000Z'),
    http: { async text() { browserCalls += 1; throw new Error('browser must not read build pages'); } },
    log: () => {}
  });
  assert.equal(browserCalls, 0);
  assert.equal(kept.builds[0].clearFrom, '9.24.10.3');
  assert.equal(kept.builds[1].recommended, 'R82.20 Take 17');
  assert.equal(calls.length > 0, true);
});

test('a blocked Cisco release notes page still keeps Check Point', async () => {
  const http = {
    async text(url) {
      if (url.includes('asarn924')) throw new Error('Cisco ASA release notes failed with HTTP 403');
      if (url.endsWith('Downloads.html')) return 'Take 17 - Initial Adoption';
      if (url.endsWith('All_Resolved_Issues.html')) return '<h2>Take 17</h2><p>Resolved CVE-2026-43499</p>';
      if (url.endsWith('.xml')) return '<rss><channel></channel></rss>';
      throw new Error(`unexpected ${url}`);
    }
  };
  const blocked = await retrieveRecommendedBuilds({
    http,
    config: { builds: { ciscoAsav: { train: '9.24' }, checkpoint19100: { release: 'R82.20' } } }
  });
  assert.equal(blocked.builds.length, 1);
  assert.equal(blocked.builds[0].id, 'checkpoint-19100');
  assert.equal(blocked.builds[0].recommended, 'R82.20 Take 17');
  assert.match(blocked.warnings[0], /HTTP 403/);

  const kept = await collectStatus({
    config: {
      ...config,
      providers: {},
      advisories: { cisco: { enabled: false }, checkpoint: { enabled: false }, citrix: { enabled: false }, f5: { enabled: false } }
    },
    now: new Date('2026-12-17T12:00:00.000Z'),
    http,
    readBuilds: true,
    readCheckpoint: false,
    readCitrix: false,
    readF5: false,
    previous: {
      builds: [{ id: 'cisco-asav', name: 'Cisco Secure Firewall ASA Virtual', recommended: '9.24.15', clearFrom: '9.24.10.3', note: '' }]
    },
    log: () => {}
  });
  assert.equal(kept.builds[0].recommended, '9.24.15');
  assert.equal(kept.builds[1].recommended, 'R82.20 Take 17');
  assert.equal(kept.buildsFeed.stale, false);
});

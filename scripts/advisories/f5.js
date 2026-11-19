import { NVD_CVE_FEED, classifyNvdCve, retainSourceAdvisories, retrieveNvdAdvisories } from './nvd.js';

export const F5_ADVISORY_PAGE = 'https://my.f5.com/manage/s/global-search/%40uri#f-f5_document_type=Security%20Advisory&aq=%40f5_archived';

const BIG_IP_CPE = /:f5:big-ip/i;
const BIG_IP_NAME = /\bBIG-IP\b/i;
const NEGATED = /\b(?:does not|do not|did not|not affect|unaffected|no impact|not impact|is not affected|not affected)\b/i;

function mentionsBigIp(description) {
  const sentences = String(description || '').split(/(?<=[.!?])\s+/);
  return sentences.some((sentence) => BIG_IP_NAME.test(sentence) && !NEGATED.test(sentence));
}

export function isBigIpLoadBalancer({ description = '', cpes = '' } = {}) {
  if (BIG_IP_CPE.test(cpes)) return true;
  return mentionsBigIp(description);
}

export function classifyF5Advisory(entry) {
  return classifyNvdCve(entry, { source: 'f5', accept: isBigIpLoadBalancer });
}

export function retainF5Advisories(incoming, previous, options = {}) {
  const retentionDays = Number.isFinite(options.retentionDays) && options.retentionDays > 0 ? options.retentionDays : 7;
  return retainSourceAdvisories(incoming, previous, { ...options, source: 'f5', retentionDays });
}

export function retrieveF5Advisories({ feedUrl = NVD_CVE_FEED, ...options } = {}) {
  return retrieveNvdAdvisories({
    ...options,
    feedUrl,
    keyword: 'BIG-IP',
    source: 'f5',
    accept: isBigIpLoadBalancer,
    label: 'F5 BIG-IP advisories'
  });
}

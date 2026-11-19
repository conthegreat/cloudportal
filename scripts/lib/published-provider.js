export function restorePublishedProviders(current, published, providerIds) {
  const base = current && current.mock !== true ? current : null;
  if (!base || !published || published.mock === true) return base;
  let events = [...(base.events || [])];
  let providers = { ...(base.providers || {}) };
  let changed = false;
  for (const providerId of providerIds || []) {
    const meta = published.providers?.[providerId];
    if (!meta) continue;
    const snapshotEvents = (published.events || []).filter((event) => event.sourceProvider === providerId);
    events = events.filter((event) => event.sourceProvider !== providerId);
    events.push(...snapshotEvents);
    providers = { ...providers, [providerId]: { ...meta } };
    changed = true;
  }
  if (!changed) return base;
  events.sort((left, right) => String(left.id).localeCompare(String(right.id)));
  return { ...base, providers, events };
}

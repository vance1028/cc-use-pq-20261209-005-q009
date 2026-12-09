import { MAX_U64 } from '../capture/wire.js';
import { COMPONENT } from '../elf/catalog.js';
import { requireEvidence } from '../errors.js';

export const REDACTED_COMPONENT = 'component-redacted';
export const REDACTED_UNRESOLVED = 'unresolved-redacted';
export const REDACTED_WINDOW = 'outside-window';
const SUB_CALL = 'redacted-subcall';
const WINDOW_SUB_CALL = 'outside-window-subcall';
const U64_TEXT = /^(0|[1-9][0-9]*)$/u;

export function parseWindowBounds(options) {
  requireEvidence(
    U64_TEXT.test(options['from-ns']) && U64_TEXT.test(options['to-ns']),
    'DISCLOSURE_WINDOW', 'Observation window bounds must be unsigned integer nanoseconds',
  );
  const fromNs = BigInt(options['from-ns']);
  const toNs = BigInt(options['to-ns']);
  requireEvidence(
    fromNs < toNs && toNs <= MAX_U64,
    'DISCLOSURE_WINDOW', 'Observation window must be a non-empty range inside the monotonic clock',
  );
  return { fromNs: fromNs.toString(), toNs: toNs.toString() };
}

export function authorizeRequest(components, report, options) {
  requireEvidence(
    Array.isArray(components) && components.length > 0,
    'DISCLOSURE_SCOPE', 'Dispatch needs at least one authorized --component',
  );
  const unique = [...new Set(components)];
  for (const component of unique) {
    requireEvidence(
      typeof component === 'string' && COMPONENT.test(component),
      'DISCLOSURE_SCOPE', 'Invalid component identifier', { component },
    );
  }
  const loaded = new Set(report.mappings.map(mapping => mapping.component));
  for (const component of unique) {
    requireEvidence(
      loaded.has(component),
      'DISCLOSURE_SCOPE', 'Component was never loaded in this sealed session', { component },
    );
  }
  const window = parseWindowBounds(options);
  return { components: unique.sort(), window };
}

function withinWindow(call, fromNs, toNs) {
  const start = BigInt(call.startNs);
  if (start < fromNs || start > toNs) return false;
  if (call.status !== 'complete') return true;
  return BigInt(call.endNs) <= toNs;
}

function redactionReason(call, allowed) {
  if (call.resolution?.status !== 'resolved') return REDACTED_UNRESOLVED;
  return allowed.has(call.resolution.component) ? REDACTED_WINDOW : REDACTED_COMPONENT;
}

function newAggregate(identity) {
  return {
    ...identity,
    complete: 0,
    incomplete: 0,
    inclusiveNs: 0n,
    exclusiveNs: 0n,
    exclusiveLimited: false,
    minimum: null,
    maximum: null,
  };
}

function orderKey(metric) {
  return JSON.stringify([metric.component, metric.symbol, metric.artifact]);
}

export function buildDisclosure(report, sourceDigest, authorization, pageSize) {
  const allowed = new Set(authorization.components);
  const fromNs = BigInt(authorization.window.fromNs);
  const toNs = BigInt(authorization.window.toNs);
  const childrenByParent = new Map();
  for (const call of report.calls) {
    if (call.parentSeq === null) continue;
    const siblings = childrenByParent.get(call.parentSeq);
    if (siblings) siblings.push(call);
    else childrenByParent.set(call.parentSeq, [call]);
  }
  const classified = report.calls.map(call => ({
    call,
    included: call.resolution?.status === 'resolved'
      && allowed.has(call.resolution.component)
      && withinWindow(call, fromNs, toNs),
    reason: null,
  }));
  for (const entry of classified) {
    if (!entry.included) entry.reason = redactionReason(entry.call, allowed);
  }
  const includedEntries = classified.filter(entry => entry.included);
  requireEvidence(
    includedEntries.length > 0,
    'DISCLOSURE_EMPTY', 'No authorized call falls inside the observation window',
  );
  const includedSeqs = new Set(includedEntries.map(entry => entry.call.entrySeq));
  const windowEntries = classified.filter(entry => {
    const start = BigInt(entry.call.startNs);
    return start >= fromNs && start <= toNs;
  });
  const boundary = windowEntries.length
    ? [windowEntries[0].call.entrySeq, windowEntries.at(-1).call.entrySeq]
    : [includedEntries[0].call.entrySeq, includedEntries.at(-1).call.entrySeq];
  const firstSeq = Math.min(boundary[0], ...report.diagnostics.map(record => record.seq));
  const lastSeq = Math.max(boundary[1], ...report.diagnostics.map(record => record.seq));

  const redactedCalls = new Map([
    [REDACTED_COMPONENT, 0],
    [REDACTED_UNRESOLVED, 0],
    [REDACTED_WINDOW, 0],
  ]);
  for (const entry of windowEntries) {
    if (!entry.included) {
      redactedCalls.set(entry.reason, redactedCalls.get(entry.reason) + 1);
    }
  }
  const indexBySeq = new Map();
  const epochRanks = new Map();
  const items = [];
  const limitationReasons = new Map();
  let exclusiveLimitedCalls = 0;
  includedEntries.forEach((entry, position) => {
    const { call } = entry;
    indexBySeq.set(call.entrySeq, position + 1);
    const laneEpochs = epochRanks.get(call.lane) ?? new Map();
    if (!laneEpochs.has(call.epoch)) laneEpochs.set(call.epoch, laneEpochs.size);
    epochRanks.set(call.lane, laneEpochs);

    let exclusiveNs = null;
    let exclusiveLimited = false;
    let limitation = null;
    if (call.status === 'complete') {
      const hiddenComplete = (childrenByParent.get(call.entrySeq) ?? [])
        .filter(child => child.status === 'complete')
        .find(child => !includedSeqs.has(child.entrySeq));
      if (hiddenComplete) {
        exclusiveLimited = true;
        limitation = redactionReason(hiddenComplete, allowed) === REDACTED_WINDOW
          ? WINDOW_SUB_CALL : SUB_CALL;
        exclusiveLimitedCalls += 1;
        limitationReasons.set(limitation, (limitationReasons.get(limitation) ?? 0) + 1);
      } else {
        exclusiveNs = BigInt(call.exclusiveNs);
        const visibleChildren = (childrenByParent.get(call.entrySeq) ?? [])
          .filter(child => child.status === 'complete' && includedSeqs.has(child.entrySeq));
        const childTime = visibleChildren.reduce(
          (sum, child) => sum + BigInt(child.inclusiveNs), 0n,
        );
        requireEvidence(
          BigInt(call.inclusiveNs) - childTime === exclusiveNs,
          'DISCLOSURE_CONSISTENCY', 'Archived exclusive duration does not match its visible call tree',
          { seq: call.entrySeq },
        );
      }
    }
    items.push({
      index: position + 1,
      lane: call.lane,
      epoch: laneEpochs.get(call.epoch),
      parentIndex: call.parentSeq !== null && indexBySeq.has(call.parentSeq)
        ? indexBySeq.get(call.parentSeq) : null,
      status: call.status,
      component: call.resolution.component,
      symbol: call.resolution.symbol.name,
      artifact: call.resolution.artifact,
      inclusiveNs: call.inclusiveNs,
      exclusiveNs: exclusiveNs === null ? null : exclusiveNs.toString(),
      ...(exclusiveLimited ? { exclusiveLimited: true, limitation } : {}),
    });
  });

  const groups = new Map();
  for (const row of items) {
    const identity = { component: row.component, artifact: row.artifact, symbol: row.symbol };
    const key = JSON.stringify(identity);
    let group = groups.get(key);
    if (!group) {
      group = newAggregate(identity);
      groups.set(key, group);
    }
    if (row.status !== 'complete') {
      group.incomplete += 1;
      continue;
    }
    const inclusive = BigInt(row.inclusiveNs);
    group.complete += 1;
    group.inclusiveNs += inclusive;
    if (row.exclusiveLimited) {
      group.exclusiveLimited = true;
    } else {
      group.exclusiveNs += BigInt(row.exclusiveNs);
    }
    if (group.minimum === null || inclusive < group.minimum) group.minimum = inclusive;
    if (group.maximum === null || inclusive > group.maximum) group.maximum = inclusive;
  }
  const metrics = [...groups.values()]
    .sort((left, right) => {
      const leftKey = orderKey(left);
      const rightKey = orderKey(right);
      return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
    })
    .map(group => ({
      component: group.component,
      artifact: group.artifact,
      symbol: group.symbol,
      complete: group.complete,
      incomplete: group.incomplete,
      inclusiveNs: group.inclusiveNs.toString(),
      exclusiveNs: group.exclusiveLimited ? null : group.exclusiveNs.toString(),
      ...(group.exclusiveLimited ? { exclusiveLimited: true } : {}),
      minInclusiveNs: group.minimum?.toString() ?? null,
      maxInclusiveNs: group.maximum?.toString() ?? null,
    }));

  const visibleDigests = new Set();
  const mappings = [];
  let redactedMappings = 0;
  for (const mapping of report.mappings) {
    if (!allowed.has(mapping.component)) {
      redactedMappings += 1;
      continue;
    }
    if (!visibleDigests.has(mapping.digest)) {
      visibleDigests.add(mapping.digest);
      mappings.push({
        component: mapping.component,
        artifact: mapping.digest,
        artifactSize: mapping.artifactSize,
      });
    }
  }
  mappings.sort((left, right) =>
    left.artifact < right.artifact ? -1 : left.artifact > right.artifact ? 1 : 0,
  );

  const diagnostics = report.diagnostics
    .filter(record => record.seq >= firstSeq && record.seq <= lastSeq)
    .map(record => {
      const row = { code: record.code, lane: record.lane };
      if (Object.hasOwn(record, 'dropped')) row.dropped = record.dropped;
      return row;
    });
  const noticeCounts = new Map();
  for (const record of diagnostics) {
    noticeCounts.set(record.code, (noticeCounts.get(record.code) ?? 0) + 1);
  }
  const notices = [...noticeCounts].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([code, count]) => ({ code, count }));
  const redactionSummary = {
    callsByReason: [...redactedCalls.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([reason, calls]) => ({ reason, calls })),
    exclusiveLimitedCalls,
    limitations: [...limitationReasons.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([reason, calls]) => ({ reason, calls })),
    redactedMappings,
  };
  const hasRedaction = redactionSummary.callsByReason.some(row => row.calls > 0)
    || redactedMappings > 0 || exclusiveLimitedCalls > 0;
  const coverage = {
    state: diagnostics.length > 0 || hasRedaction ? 'qualified' : 'complete',
    notices,
  };
  const lanes = [...epochRanks.entries()]
    .sort(([left], [right]) => left - right)
    .map(([lane, ranks]) => ({ lane, epochs: ranks.size }));

  const pages = [];
  for (let start = 0; start < items.length; start += pageSize) {
    pages.push({ page: pages.length + 1, items: items.slice(start, start + pageSize) });
  }
  const manifest = {
    pageSize,
    totalCalls: items.length,
    pages: pages.map(page => ({ page: page.page, calls: page.items.length })),
  };
  const body = {
    evidence: {
      session: report.evidence.session,
      sourceDigest,
      workload: report.workload,
      clock: report.evidence.clock,
    },
    authorization,
    coverage,
    redaction: redactionSummary,
    lanes,
    mappings,
    metrics,
    diagnostics,
    manifest,
  };
  return { body, pages };
}

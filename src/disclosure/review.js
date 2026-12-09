import { SHA256 } from '../capture/wire.js';
import { requireEvidence } from '../errors.js';
import { readBundle } from './bundle.js';

function aggregate(items) {
  const groups = new Map();
  for (const row of items) {
    const identity = { component: row.component, artifact: row.artifact, symbol: row.symbol };
    const key = JSON.stringify(identity);
    let group = groups.get(key);
    if (!group) {
      group = { ...identity, complete: 0, incomplete: 0, inclusiveNs: 0n, exclusiveNs: 0n, limited: false, minimum: null, maximum: null };
      groups.set(key, group);
    }
    if (row.status !== 'complete') {
      group.incomplete += 1;
      continue;
    }
    const inclusive = BigInt(row.inclusiveNs);
    group.complete += 1;
    group.inclusiveNs += inclusive;
    if (row.exclusiveLimited) group.limited = true;
    else group.exclusiveNs += BigInt(row.exclusiveNs);
    if (group.minimum === null || inclusive < group.minimum) group.minimum = inclusive;
    if (group.maximum === null || inclusive > group.maximum) group.maximum = inclusive;
  }
  return [...groups.values()].map(group => ({
    component: group.component,
    artifact: group.artifact,
    symbol: group.symbol,
    complete: group.complete,
    incomplete: group.incomplete,
    inclusiveNs: group.inclusiveNs.toString(),
    exclusiveNs: group.limited ? null : group.exclusiveNs.toString(),
    ...(group.limited ? { exclusiveLimited: true } : {}),
    minInclusiveNs: group.minimum?.toString() ?? null,
    maxInclusiveNs: group.maximum?.toString() ?? null,
  })).sort((left, right) => {
    const leftKey = JSON.stringify([left.component, left.symbol, left.artifact]);
    const rightKey = JSON.stringify([right.component, right.symbol, right.artifact]);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

function checkContinuity(body, items) {
  const failures = [];
  const indices = new Set(items.map(row => row.index));
  let expected = 1;
  for (const row of items) {
    if (row.index !== expected) {
      failures.push({ code: 'REVIEW_INDEX_GAP', at: row.index, expected });
      expected = row.index;
    }
    if (row.parentIndex !== null && !indices.has(row.parentIndex)) {
      failures.push({ code: 'REVIEW_PARENT_MISSING', at: row.index, parentIndex: row.parentIndex });
    }
    expected += 1;
  }
  if (items.length && items.at(-1).index !== body.manifest.totalCalls) {
    failures.push({ code: 'REVIEW_TRUNCATED', total: body.manifest.totalCalls, present: items.length });
  }
  return failures;
}

export async function review(root, { expect } = {}) {
  requireEvidence(
    expect === undefined || (typeof expect === 'string' && SHA256.test(expect)),
    'REVIEW_ARGUMENTS', 'Expected disclosure digest must be lowercase SHA-256',
  );
  const bundle = await readBundle(root);
  const { body, pages, problems } = bundle;
  if (expect !== undefined) {
    requireEvidence(
      expect === bundle.digest,
      'REVIEW_RECEIPT', 'Supplied receipt does not match this disclosure',
      { expected: expect, found: bundle.digest },
    );
  }
  const items = pages.flatMap(page => page.items);
  const failures = [...problems, ...checkContinuity(body, items)];
  if (failures.length === 0) {
    const recomputed = aggregate(items);
    requireEvidence(
      JSON.stringify(recomputed) === JSON.stringify(body.metrics),
      'REVIEW_METRICS', 'Disclosure metrics cannot be reproduced from its verified pages',
    );
    const listed = body.manifest.pages.map(row => row.calls).reduce((sum, calls) => sum + calls, 0);
    requireEvidence(
      listed === body.manifest.totalCalls && items.length === body.manifest.totalCalls,
      'REVIEW_MANIFEST', 'Disclosure page counts do not cover the declared call range',
    );
  }
  const verifiedPages = pages.map(page => page.page);
  const missingPages = problems
    .filter(problem => problem.code === 'DISCLOSURE_PAGE_MISSING')
    .map(problem => problem.page);
  const damagedPages = problems
    .filter(problem => problem.code !== 'DISCLOSURE_PAGE_MISSING' && problem.page !== null)
    .map(problem => ({ page: problem.page, code: problem.code }));
  return {
    status: failures.length === 0 ? 'verified-disclosure' : 'disclosure-damaged',
    session: body.evidence.session,
    sourceDigest: body.evidence.sourceDigest,
    workload: body.evidence.workload,
    clock: body.evidence.clock,
    envelopeDigest: bundle.digest,
    receiptMatched: expect === undefined ? null : expect === bundle.digest,
    authorization: body.authorization,
    coverage: body.coverage,
    redaction: body.redaction,
    manifest: body.manifest,
    verifiedPages,
    missingPages,
    damagedPages,
    limitations: body.redaction.limitations,
    failures,
  };
}

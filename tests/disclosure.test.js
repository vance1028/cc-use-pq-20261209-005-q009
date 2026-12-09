import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Archive } from '../src/report/archive.js';
import { dispatch } from '../src/lab.js';
import { review } from '../src/disclosure/review.js';
import { readBundle, BUNDLE_FORMAT } from '../src/disclosure/bundle.js';
import { compareDisclosures } from '../src/disclosure/compare.js';

const session = 'ab'.repeat(16);
const other = 'cd'.repeat(16);
const alphaArtifact = 'a1'.repeat(32);
const betaArtifact = 'b2'.repeat(32);
const gammaArtifact = 'c3'.repeat(32);
const biasAlpha = '0x700000000000';
const biasGamma = '0x710000000000';

function resolved(component, artifact, symbol, offset) {
  return {
    status: 'resolved',
    instance: component === 'alpha' ? 1 : component === 'beta' ? 3 : 2,
    artifact,
    component,
    offset,
    symbol: { name: symbol, start: offset, end: '0x' + (BigInt(offset) + 0x10n).toString(16) },
  };
}

const calls = [
  {
    call: 10, lane: 1, epoch: 0, entrySeq: 2, parentSeq: null, endSeq: 9,
    pc: '0x700000000020', resolution: resolved('alpha', alphaArtifact, 'alpha_outer', '0x20'),
    startNs: '100', endNs: '500', status: 'complete', inclusiveNs: '400', exclusiveNs: '120',
  },
  {
    call: 11, lane: 1, epoch: 0, entrySeq: 3, parentSeq: 2, endSeq: 4,
    pc: '0x710000000030', resolution: resolved('gamma', gammaArtifact, 'gamma_hidden', '0x30'),
    startNs: '120', endNs: '220', status: 'complete', inclusiveNs: '100', exclusiveNs: '100',
  },
  {
    call: 12, lane: 1, epoch: 0, entrySeq: 5, parentSeq: 2, endSeq: 6,
    pc: '0x700000000040', resolution: resolved('alpha', alphaArtifact, 'alpha_inner', '0x40'),
    startNs: '240', endNs: '340', status: 'complete', inclusiveNs: '100', exclusiveNs: '100',
  },
  {
    call: 13, lane: 2, epoch: 0, entrySeq: 7, parentSeq: null, endSeq: 8,
    pc: '0x720000000010', resolution: resolved('beta', betaArtifact, 'beta_leaf', '0x10'),
    startNs: '300', endNs: '420', status: 'complete', inclusiveNs: '120', exclusiveNs: '120',
  },
  {
    call: 14, lane: 1, epoch: 0, entrySeq: 10, parentSeq: null, endSeq: 11,
    pc: '0x710000000050', resolution: resolved('gamma', gammaArtifact, 'gamma_other', '0x50'),
    startNs: '520', endNs: '560', status: 'complete', inclusiveNs: '40', exclusiveNs: '40',
  },
  {
    call: 15, lane: 1, epoch: 0, entrySeq: 12, parentSeq: null, endSeq: 13,
    pc: '0x700000000060', resolution: resolved('alpha', alphaArtifact, 'alpha_inner', '0x60'),
    startNs: '600', endNs: '700', status: 'complete', inclusiveNs: '100', exclusiveNs: '100',
  },
  {
    call: 16, lane: 1, epoch: 0, entrySeq: 14, parentSeq: null, endSeq: 15,
    pc: '0x700000000080', resolution: { status: 'unmapped', pc: '0x730000000000' },
    startNs: '720', endNs: '760', status: 'complete', inclusiveNs: '40', exclusiveNs: '40',
  },
  {
    call: 17, lane: 1, epoch: 1, entrySeq: 17, parentSeq: null, endSeq: 18,
    pc: '0x700000000090', resolution: resolved('alpha', alphaArtifact, 'alpha_outer', '0x90'),
    startNs: '800', endNs: '900', status: 'capture-loss', inclusiveNs: null, exclusiveNs: null,
  },
];

function mappings() {
  return [
    {
      instance: 1, digest: alphaArtifact, component: 'alpha', artifactSize: 1000, bias: biasAlpha,
      loadSeq: 1, loadNs: '90', unloadSeq: 19, unloadNs: '950',
      ranges: [{ start: '0x700000000000', end: '0x700000010000' }],
    },
    {
      instance: 2, digest: gammaArtifact, component: 'gamma', artifactSize: 800,
      bias: biasGamma, loadSeq: 1, loadNs: '95', unloadSeq: 19, unloadNs: '950',
      ranges: [{ start: '0x710000000000', end: '0x710000010000' }],
    },
    {
      instance: 3, digest: betaArtifact, component: 'beta', artifactSize: 600,
      bias: '0x720000000000', loadSeq: 1, loadNs: '96', unloadSeq: 19, unloadNs: '950',
      ranges: [{ start: '0x720000000000', end: '0x720000010000' }],
    },
  ];
}

function report(id = session) {
  return {
    workload: 'joint-observation-v1',
    evidence: { session: id, clock: 'monotonic-ns', events: 18, lastNs: '950' },
    counts: { calls: 8, complete: 7, incomplete: 1, unresolved: 1, unresolvedComplete: 1 },
    coverage: {
      state: 'qualified',
      notices: [{ code: 'reported-loss', count: 1 }],
    },
    lanes: [
      { lane: 1, lossEpochs: 1, dropped: 3 },
      { lane: 2, lossEpochs: 0, dropped: 0 },
    ],
    calls,
    mappings: mappings(),
    diagnostics: [
      { code: 'reported-loss', seq: 16, lane: 1, dropped: 3 },
      { code: 'unmapped', seq: 14, lane: 1, pc: '0x730000000000' },
    ],
    metrics: [],
  };
}

async function workspace(t) {
  const root = await mkdtemp(join(tmpdir(), 'lensline-disclosure-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const archive = new Archive(join(root, 'archive'));
  const sealed = await archive.store(report());
  await archive.store(report(other));
  return { root, archive, digest: sealed.digest };
}

const fullWindow = { 'from-ns': '0', 'to-ns': '1000' };

test('dispatch keeps authorized calls and strips every name, address and hidden linkage', async t => {
  const { archive, digest, root } = await workspace(t);
  const out = join(root, 'alpha-bundle');
  const receipt = await dispatch(archive, {
    session, out, components: ['alpha'], ...fullWindow, pageSize: 2,
  });
  assert.equal(receipt.sourceDigest, digest);
  assert.equal(receipt.envelopeDigest.length, 64);
  assert.deepEqual(receipt.authorization.components, ['alpha']);
  assert.equal(receipt.pages, 2);

  const bundle = await readBundle(out);
  assert.deepEqual(bundle.problems, []);
  const raw = await readFile(join(out, 'envelope.json'), 'utf8');
  for (const secret of ['gamma', 'beta', biasGamma, '0x710000000030', '0x730000000000']) {
    assert.ok(!raw.includes(secret), 'envelope leaks ' + secret);
  }
  const pages = await Promise.all([1, 2].map(page =>
    readFile(join(out, 'page-00' + page + '.json'), 'utf8')));
  const pageText = pages.join('\n');
  for (const secret of ['gamma', 'beta', 'pc', 'offset', 'bias', 'startNs', 'endNs', 'parentSeq']) {
    assert.ok(!pageText.includes(secret), 'pages leak ' + secret);
  }

  const items = bundle.pages.flatMap(page => page.items);
  assert.deepEqual(items.map(row => [row.index, row.symbol, row.status]), [
    [1, 'alpha_outer', 'complete'],
    [2, 'alpha_inner', 'complete'],
    [3, 'alpha_inner', 'complete'],
    [4, 'alpha_outer', 'capture-loss'],
  ]);
  const outer = items[0];
  assert.equal(outer.exclusiveLimited, true);
  assert.equal(outer.exclusiveNs, null);
  assert.equal(outer.limitation, 'redacted-subcall');
  assert.equal(outer.parentIndex, null);
  assert.equal(items[1].parentIndex, 1);
  assert.equal(items[1].exclusiveNs, '100');
  assert.equal(items[3].epoch, 1);

  assert.deepEqual(bundle.body.redaction.callsByReason, [
    { reason: 'component-redacted', calls: 3 },
    { reason: 'outside-window', calls: 0 },
    { reason: 'unresolved-redacted', calls: 1 },
  ]);
  assert.equal(bundle.body.redaction.exclusiveLimitedCalls, 1);
  assert.equal(bundle.body.redaction.redactedMappings, 2);
  assert.deepEqual(bundle.body.mappings, [
    { component: 'alpha', artifact: alphaArtifact, artifactSize: 1000 },
  ]);
});

test('a single hidden child never leaves enough figures to recover its duration', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'beta-bundle');
  await dispatch(archive, { session, out, components: ['beta'], ...fullWindow });
  const { body } = await readBundle(out);
  const leaf = body.metrics.find(row => row.symbol === 'beta_leaf');
  assert.equal(leaf.complete, 1);
  assert.equal(leaf.exclusiveNs, '120');
  const envelopeText = await readFile(join(out, 'envelope.json'), 'utf8');
  assert.ok(!envelopeText.includes('"inclusiveNs":"100"'), 'hidden child duration figure survives');
  assert.ok(!/0x[0-9a-f]+/u.test(envelopeText), 'address-shaped text survives in envelope');
});

test('metrics recompute from visible pages and review fails closed on a wrong receipt', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'alpha-bundle-2');
  const receipt = await dispatch(archive, { session, out, components: ['alpha'], ...fullWindow });
  const good = await review(out);
  assert.equal(good.status, 'verified-disclosure');
  assert.equal(good.envelopeDigest, receipt.envelopeDigest);
  assert.equal(good.receiptMatched, null);
  assert.deepEqual(good.missingPages, []);
  assert.deepEqual(good.damagedPages, []);

  const matched = await review(out, { expect: receipt.envelopeDigest });
  assert.equal(matched.receiptMatched, true);
  await assert.rejects(review(out, { expect: 'd'.repeat(64) }), { code: 'REVIEW_RECEIPT' });

  const { body } = await readBundle(out);
  const inner = body.metrics.find(row => row.symbol === 'alpha_inner');
  assert.equal(inner.complete, 2);
  assert.equal(inner.inclusiveNs, '200');
  assert.equal(inner.exclusiveNs, '200');
  const outerMetric = body.metrics.find(row => row.symbol === 'alpha_outer');
  assert.equal(outerMetric.exclusiveLimited, true);
  assert.equal(outerMetric.exclusiveNs, null);
});

test('review localizes a missing page and a tampered page instead of trusting the rest', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'damaged-bundle');
  const receipt = await dispatch(archive, {
    session, out, components: ['alpha'], ...fullWindow, pageSize: 1,
  });
  await rm(join(out, 'page-002.json'));
  const pageOne = join(out, 'page-001.json');
  const raw = JSON.parse(await readFile(pageOne, 'utf8'));
  raw.items[0].symbol = 'alpha_changed';
  await writeFile(pageOne, JSON.stringify(raw));

  const result = await review(out, { expect: receipt.envelopeDigest });
  assert.equal(result.status, 'disclosure-damaged');
  assert.deepEqual(result.missingPages, [2]);
  assert.deepEqual(result.damagedPages.map(row => row.page), [1]);
  assert.ok(result.failures.some(row => row.code === 'DISCLOSURE_PAGE_MISSING' && row.page === 2));
  assert.ok(result.failures.some(row => row.code === 'DISCLOSURE_PAGE_DIGEST' && row.page === 1));
  assert.equal(result.receiptMatched, true, 'envelope receipt itself still verifies');
});

test('review flags an undeclared extra page without a page number in the damage list', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'extra-page-bundle');
  const receipt = await dispatch(archive, {
    session, out, components: ['alpha'], ...fullWindow, pageSize: 1,
  });
  await writeFile(join(out, 'page-009.json'), JSON.stringify({
    format: 'lensline-disclosure-page-v1', page: 9, items: [],
  }));
  const result = await review(out, { expect: receipt.envelopeDigest });
  assert.equal(result.status, 'disclosure-damaged');
  assert.ok(result.failures.some(row => row.code === 'DISCLOSURE_PAGE_UNDECLARED' && row.name === 'page-009.json'));
  assert.deepEqual(result.damagedPages, []);
});

test('dispatch refuses empty windows, unknown components and existing output directories', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'empty-window');
  await assert.rejects(
    dispatch(archive, { session, out, components: ['alpha'], 'from-ns': '2000', 'to-ns': '3000' }),
    { code: 'DISCLOSURE_EMPTY' },
  );
  await assert.rejects(
    dispatch(archive, { session, out, components: ['delta'], ...fullWindow }),
    { code: 'DISCLOSURE_SCOPE' },
  );
  await assert.rejects(
    dispatch(archive, { session, out, components: ['alpha'], 'from-ns': '900', 'to-ns': '100' }),
    { code: 'DISCLOSURE_WINDOW' },
  );
  await dispatch(archive, { session, out, components: ['alpha'], ...fullWindow });
  await assert.rejects(
    dispatch(archive, { session, out, components: ['alpha'], ...fullWindow }),
    { code: 'DISCLOSURE_OUTPUT' },
  );
});

test('window boundaries exclude crossing calls and record the window redaction', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'windowed-bundle');
  await dispatch(archive, {
    session, out, components: ['alpha'], 'from-ns': '550', 'to-ns': '750',
  });
  const { body } = await readBundle(out);
  assert.deepEqual(
    (await readBundle(out)).pages.flatMap(page => page.items).map(row => [row.index, row.symbol]),
    [[1, 'alpha_inner']],
  );
  assert.deepEqual(body.redaction.callsByReason, [
    { reason: 'component-redacted', calls: 0 },
    { reason: 'outside-window', calls: 0 },
    { reason: 'unresolved-redacted', calls: 1 },
  ]);
  assert.equal(body.authorization.window.fromNs, '550');
  assert.equal(body.authorization.window.toNs, '750');
});

async function alphaBundle(archive, root, name, id, components, window) {
  const out = join(root, name);
  const receipt = await dispatch(archive, {
    session: id, out, components, ...window, pageSize: 10,
  });
  const bundle = await readBundle(out);
  assert.equal(bundle.digest, receipt.envelopeDigest);
  return bundle;
}

test('contrast compares shared evidence but never reads authorization gaps as real changes', async t => {
  const { archive, root } = await workspace(t);
  const narrow = await alphaBundle(archive, root, 'narrow', session, ['alpha'], fullWindow);
  const broad = await alphaBundle(archive, root, 'broad', other, ['alpha', 'beta'], fullWindow);

  const result = compareDisclosures(narrow, broad);
  assert.equal(result.scope.limited, true);
  assert.deepEqual(result.scope.onlyInCandidate, ['beta']);
  const outer = result.groups.find(row => row.symbol === 'alpha_outer');
  assert.equal(outer.status, 'scope-limited');
  const inner = result.groups.find(row => row.symbol === 'alpha_inner');
  assert.equal(inner.status, 'scope-limited');
  const betaRow = result.groups.find(row => row.component === 'beta');
  assert.equal(betaRow.status, 'outside-authorization');
  assert.ok(result.groups.every(row => !Object.hasOwn(row, 'meanInclusiveDelta')));

  const equalWindow = await alphaBundle(archive, root, 'equal', other, ['alpha'], fullWindow);
  const aligned = compareDisclosures(narrow, equalWindow);
  assert.equal(aligned.scope.limited, false);
  const comparable = aligned.groups.find(row => row.symbol === 'alpha_inner');
  assert.deepEqual(comparable.meanInclusiveDelta, { numeratorNs: '0', denominator: '1' });
  assert.equal(comparable.meanExclusiveDelta.numeratorNs, '0');
  const outerCompared = aligned.groups.find(row => row.symbol === 'alpha_outer');
  assert.equal(outerCompared.status, 'comparable');
  assert.equal(outerCompared.exclusiveStatus, 'evidence-limited');
  assert.ok(!Object.hasOwn(outerCompared, 'meanExclusiveDelta'));

  const mismatched = {
    ...broad,
    body: { ...broad.body, evidence: { ...broad.body.evidence, workload: 'joint-observation-v2' } },
  };
  await assert.rejects(
    async () => compareDisclosures(narrow, mismatched),
    { code: 'DISCLOSURE_CONTEXT' },
  );
});

test('contrast treats a different window as a scope limit, not a disappearance', async t => {
  const { archive, root } = await workspace(t);
  const first = await alphaBundle(archive, root, 'win-a', session, ['alpha'], fullWindow);
  const shifted = await alphaBundle(
    archive, root, 'win-b', other, ['alpha'], { 'from-ns': '2000', 'to-ns': '3000' },
  ).catch(error => {
    assert.equal(error.code, 'DISCLOSURE_EMPTY');
    return null;
  });
  assert.equal(shifted, null);
  const laterWindow = await alphaBundle(
    archive, root, 'win-c', other, ['alpha'], { 'from-ns': '550', 'to-ns': '750' },
  );
  const result = compareDisclosures(first, laterWindow);
  assert.equal(result.scope.sameWindow, false);
  assert.equal(result.scope.limited, true);
  assert.ok(result.groups.every(row => row.status === 'scope-limited'));
  assert.ok(result.groups.every(row => !Object.hasOwn(row, 'meanInclusiveDelta')));
});

test('contrast distinguishes a clean absent symbol from a symbol hidden by redaction', async t => {
  const { archive, root } = await workspace(t);
  const cleanAlpha = await alphaBundle(archive, root, 'clean', session, ['alpha'], fullWindow);
  const betaOnly = await alphaBundle(archive, root, 'beta', other, ['beta'], fullWindow);
  const result = compareDisclosures(cleanAlpha, betaOnly);
  const alphaRow = result.groups.find(row => row.component === 'alpha');
  const betaRow = result.groups.find(row => row.component === 'beta');
  assert.equal(alphaRow.status, 'outside-authorization');
  assert.equal(betaRow.status, 'outside-authorization');
  assert.deepEqual(result.scope.commonComponents, []);
});

function syntheticBundle(digest, metrics, redactions) {
  return {
    digest,
    body: {
      evidence: { session: digest, workload: 'synthetic', clock: 'monotonic-ns' },
      authorization: { components: ['alpha'], window: { fromNs: '0', toNs: '1000' } },
      coverage: { state: 'complete', notices: [] },
      redaction: { callsByReason: redactions.map(([reason, calls]) => ({ reason, calls })) },
      metrics,
    },
  };
}

test('contrast labels clean absence separately from redaction-hidden absence', () => {
  const metric = {
    component: 'alpha', artifact: 'a1', symbol: 'fn', complete: 2, incomplete: 0,
    inclusiveNs: '20', exclusiveNs: '20', minInclusiveNs: '8', maxInclusiveNs: '12',
  };
  const clean = compareDisclosures(
    syntheticBundle('1'.repeat(32), [metric], []),
    syntheticBundle('2'.repeat(32), [], []),
  );
  assert.equal(clean.groups[0].status, 'not-observed-in-window');

  const hidden = compareDisclosures(
    syntheticBundle('1'.repeat(32), [metric], []),
    syntheticBundle('2'.repeat(32), [], [['component-redacted', 2]]),
  );
  assert.equal(hidden.groups[0].status, 'evidence-limited');

  const incomplete = { ...metric, complete: 0, incomplete: 1 };
  const partial = compareDisclosures(
    syntheticBundle('1'.repeat(32), [metric], []),
    syntheticBundle('2'.repeat(32), [incomplete], []),
  );
  assert.equal(partial.groups[0].status, 'evidence-limited');
});

test('bundle envelope uses the declared format and stable digest', async t => {
  const { archive, root } = await workspace(t);
  const out = join(root, 'format-bundle');
  const receipt = await dispatch(archive, { session, out, components: ['alpha'], ...fullWindow });
  const envelope = JSON.parse(await readFile(join(out, 'envelope.json'), 'utf8'));
  assert.equal(envelope.format, BUNDLE_FORMAT);
  const reopened = await readBundle(out);
  assert.equal(reopened.digest, receipt.envelopeDigest);
});

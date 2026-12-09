import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compileWorkload, insertLoss, recordWorkload } from '../tests/fixtures/native-workload.js';

const root = await mkdtemp(join(tmpdir(), 'lensline-acceptance-'));
const store = join(root, 'archive');
const goodA = '1'.repeat(32);
const goodB = '2'.repeat(32);
const gap = '3'.repeat(32);
const cli = (command, ...args) => JSON.parse(execFileSync(
  process.execPath, ['src/main.js', command, '--store', store, ...args], { encoding: 'utf8' },
));
const cliRaw = (command, ...args) => JSON.parse(execFileSync(
  process.execPath, ['src/main.js', command, ...args], { encoding: 'utf8' },
));
const intake = input => [
  '--capture', input.capture, '--catalog', input.catalog, '--workload', input.workload,
];

try {
  const workload = await compileWorkload(root);
  const baseline = await recordWorkload(root, workload, 0, goodA);
  const candidate = await recordWorkload(root, workload, 1, goodB);
  const damaged = await recordWorkload(root, workload, 0, gap, insertLoss);
  assert.deepEqual(baseline.values, [108, 108]);
  assert.deepEqual(candidate.values, [116, 116]);

  const first = cli('ingest', ...intake(baseline));
  const second = cli('ingest', ...intake(candidate));
  const damagedResult = cli('ingest', ...intake(damaged));
  assert.equal(first.coverage.state, 'complete');
  assert.equal(second.coverage.state, 'complete');
  assert.equal(damagedResult.coverage.state, 'qualified');

  const retry = cli('ingest', ...intake(baseline));
  assert.equal(retry.reused, true);
  assert.equal(retry.digest, first.digest);
  const map = cli('read', '--session', goodA, '--view', 'mappings').items[0];
  assert.equal(BigInt(map.bias), baseline.events[0].bias);
  assert.equal(map.digest, workload.variants[0].digest);
  const calls = cli('read', '--session', goodA, '--view', 'calls').items;
  assert.equal(calls.length, 8);
  assert.equal(calls[1].resolution.symbol.name, 'calibrate');
  assert.equal(calls[1].parentSeq, calls[0].entrySeq);
  const children = calls.filter(call => call.parentSeq === calls[0].entrySeq);
  assert.equal(
    BigInt(calls[0].inclusiveNs) - BigInt(calls[0].exclusiveNs),
    children.reduce((total, call) => total + BigInt(call.inclusiveNs), 0n),
  );

  const validComparison = cli('compare', '--baseline', goodA, '--candidate', goodB);
  assert.deepEqual(validComparison.groups.map(group => group.status), ['comparable', 'comparable']);
  const qualifiedComparison = cli('compare', '--baseline', goodA, '--candidate', gap);
  assert.ok(qualifiedComparison.groups.every(group => group.status === 'evidence-limited'));
  const diagnoses = cli('read', '--session', gap, '--view', 'diagnostics').items;
  const partial = cli('read', '--session', gap, '--view', 'calls').items;
  assert.ok(diagnoses.some(row => row.code === 'reported-loss' && row.dropped === 3));
  assert.ok(partial.some(call => call.status === 'capture-loss' && call.inclusiveNs === null));
  assert.ok(partial.some(call => call.call === 20 && call.status === 'complete'));

  const broken = join(root, 'truncated.ctrc');
  await writeFile(broken, (await readFile(baseline.capture)).subarray(0, -5));
  const rejected = spawnSync(process.execPath, [
    'src/main.js', 'ingest', '--store', store, ...intake({ ...baseline, capture: broken }),
  ], { encoding: 'utf8' });
  assert.equal(rejected.status, 1);
  assert.equal(JSON.parse(rejected.stderr).code, 'TRUNCATED');
  assert.deepEqual(cli('list').sessions, [goodA, goodB, gap]);

  const windowOf = recorded => ({
    from: recorded.events[1].time.toString(),
    to: (recorded.events.at(-1).time + 1000n).toString(),
  });
  const bundleA = join(root, 'bundle-a');
  const bundleB = join(root, 'bundle-b');
  const dispatchArgs = (session, out, window) => [
    'dispatch', '--store', store, '--session', session, '--out', out,
    '--component', 'mean-probe', '--from-ns', window.from, '--to-ns', window.to,
  ];
  const disclosureA = JSON.parse(spawnSync(process.execPath, [
    'src/main.js', ...dispatchArgs(goodA, bundleA, windowOf(baseline)),
  ], { encoding: 'utf8' }).stdout);
  JSON.parse(spawnSync(process.execPath, [
    'src/main.js', ...dispatchArgs(goodB, bundleB, windowOf(candidate)),
  ], { encoding: 'utf8' }).stdout);
  const reviewed = cliRaw('review', '--bundle', bundleA, '--expect', disclosureA.envelopeDigest);
  assert.equal(reviewed.status, 'verified-disclosure');
  assert.equal(reviewed.receiptMatched, true);
  assert.equal(reviewed.sourceDigest, first.digest);
  assert.ok(reviewed.verifiedPages.length >= 1);
  const envelopeText = await readFile(join(bundleA, 'envelope.json'), 'utf8');
  assert.ok(!/0x[0-9a-f]+/u.test(envelopeText), 'disclosure envelope must not contain addresses');
  assert.ok(!envelopeText.includes('"pc"') && !envelopeText.includes('"bias"'));

  const tampered = join(root, 'bundle-tampered');
  spawnSync('cp', ['-r', bundleA, tampered]);
  const pagePath = join(tampered, 'page-001.json');
  const page = JSON.parse(await readFile(pagePath, 'utf8'));
  page.items[0].symbol = 'renamed_symbol';
  await writeFile(pagePath, JSON.stringify(page));
  const damagedReview = cliRaw('review', '--bundle', tampered);
  assert.equal(damagedReview.status, 'disclosure-damaged');
  assert.deepEqual(damagedReview.damagedPages.map(row => row.page), [1]);

  const disclosureCompare = cliRaw('contrast', '--baseline-bundle', bundleA, '--candidate-bundle', bundleB);
  assert.equal(disclosureCompare.scope.limited, true);
  assert.equal(disclosureCompare.scope.sameWindow, false);
  assert.ok(disclosureCompare.groups.length >= 1);
  assert.ok(disclosureCompare.groups.every(group => !Object.hasOwn(group, 'meanInclusiveDelta')));

  process.stdout.write(JSON.stringify({
    versions: workload.variants.map(variant => variant.digest),
    symbols: validComparison.groups.map(group => group.symbol),
    observedMean: { baseline: baseline.values[0], candidate: candidate.values[0] },
    cleanCalls: first.counts.complete,
    partialCalls: damagedResult.counts.incomplete,
    recoveredCalls: partial.filter(call => call.status === 'complete' && call.epoch === 1).length,
    suppressedComparisons: qualifiedComparison.groups.length,
    retryDigestMatched: retry.digest === first.digest,
    truncatedRejected: JSON.parse(rejected.stderr).code,
    disclosurePages: disclosureA.pages,
    disclosureCalls: disclosureA.totalCalls,
    disclosureReview: reviewed.status,
    tamperLocalized: damagedReview.damagedPages,
    disclosureContrastGroups: disclosureCompare.groups.map(group => group.status),
  }) + '\n');
} finally {
  await rm(root, { recursive: true, force: true });
}

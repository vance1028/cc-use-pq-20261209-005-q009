import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { readCapture } from './capture/reader.js';
import { MAX_CAPTURE_BYTES } from './capture/wire.js';
import { COMPONENT, loadCatalog } from './elf/catalog.js';
import { requireEvidence } from './errors.js';
import { Replay } from './replay/calls.js';
import { compareReports, projectMetrics } from './report/metrics.js';
import { writeBundle } from './disclosure/bundle.js';
import { authorizeRequest, buildDisclosure } from './disclosure/redact.js';

export async function analyze({ capture, catalog, workload }) {
  requireEvidence(typeof workload === 'string' && COMPONENT.test(workload), 'WORKLOAD', 'Invalid workload identifier');
  const artifacts = await loadCatalog(catalog);
  const replay = new Replay(artifacts);
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const handle = await open(capture, flags);
  let evidence;
  try {
    const info = await handle.stat();
    requireEvidence(info.isFile(), 'FILE_TYPE', 'Expected a regular local capture file');
    requireEvidence(info.size <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
    const chunks = handle.createReadStream({ autoClose: false });
    evidence = await readCapture(chunks, { onEvent: event => replay.accept(event) });
    requireEvidence(evidence.byteLength === info.size, 'FILE_CHANGED', 'Capture changed size during analysis');
  } finally {
    await handle.close();
  }
  return { workload, ...projectMetrics(replay.finish(evidence)) };
}

export async function ingest(archive, request) {
  const report = await analyze(request);
  const { counts, coverage } = report;
  return { ...await archive.store(report), counts, coverage };
}

export async function compare(archive, baseline, candidate) {
  const [left, right] = await Promise.all([archive.read(baseline), archive.read(candidate)]);
  return {
    baselineDigest: left.digest,
    candidateDigest: right.digest,
    ...compareReports(left.report, right.report),
  };
}

export async function dispatch(archive, request) {
  const components = request.components;
  const pageSize = request.pageSize ?? 50;
  requireEvidence(
    Number.isSafeInteger(pageSize) && pageSize >= 1 && pageSize <= 500,
    'DISCLOSURE_FORMAT', 'Disclosure page size must be between 1 and 500',
  );
  const sealed = await archive.read(request.session);
  const authorization = authorizeRequest(components, sealed.report, request);
  const disclosure = buildDisclosure(sealed.report, sealed.digest, authorization, pageSize);
  const receipt = await writeBundle(request.out, disclosure);
  return {
    session: sealed.report.evidence.session,
    sourceDigest: sealed.digest,
    authorization,
    envelopeDigest: receipt.digest,
    pages: receipt.pages,
    totalCalls: disclosure.body.manifest.totalCalls,
    redaction: disclosure.body.redaction,
    out: receipt.root,
  };
}

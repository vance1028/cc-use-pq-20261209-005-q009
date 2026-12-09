import { randomUUID } from 'node:crypto';
import { mkdir, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { sha256, SHA256 } from '../capture/wire.js';
import { readBoundedFile } from '../elf/catalog.js';
import { requireEvidence } from '../errors.js';

export const BUNDLE_FORMAT = 'lensline-disclosure-v1';
const PAGE_FORMAT = 'lensline-disclosure-page-v1';
const MAX_BUNDLE_BYTES = 192 * 1024 * 1024;
const PAGE_PATTERN = /^page-([0-9]{3})\.json$/u;
const ENVELOPE_NAME = 'envelope.json';
const PAGE_PREFIX = 'page-';

function canonical(value) {
  return Buffer.from(JSON.stringify(value), 'utf8');
}

function pageName(page) {
  return PAGE_PREFIX + String(page).padStart(3, '0') + '.json';
}

function pageFile(page) {
  const content = canonical({ format: PAGE_FORMAT, page: page.page, items: page.items });
  return { name: pageName(page.page), content, digest: sha256(content) };
}

export async function writeBundle(root, bundle) {
  requireEvidence(
    Number.isSafeInteger(bundle.body.manifest.pageSize)
      && bundle.body.manifest.pageSize >= 1
      && bundle.body.manifest.pageSize <= 500 && bundle.pages.length > 0,
    'DISCLOSURE_FORMAT', 'Invalid disclosure page sizing',
  );
  const parent = dirname(root);
  await mkdir(parent, { recursive: true });
  const staging = join(parent, '.' + randomUUID() + '.tmp');
  try {
    await mkdir(staging, { recursive: false, mode: 0o700 });
    const pageDigests = [];
    for (const page of bundle.pages) {
      const file = pageFile(page);
      await writeFile(join(staging, file.name), file.content, { mode: 0o600 });
      pageDigests.push({ page: page.page, digest: file.digest, calls: page.items.length });
    }
    const expectedPages = bundle.body.manifest.pages;
    requireEvidence(
      pageDigests.length === expectedPages.length
        && pageDigests.every((row, index) =>
          row.page === index + 1 && row.calls === expectedPages[index].calls),
      'DISCLOSURE_FORMAT', 'Disclosure manifest does not match its pages',
    );
    const envelopeBody = { ...bundle.body, pages: pageDigests };
    const envelope = canonical({ format: BUNDLE_FORMAT, body: envelopeBody });
    await writeFile(join(staging, ENVELOPE_NAME), envelope, { mode: 0o600 });
    try {
      await rename(staging, root);
    } catch (error) {
      if (error.code === 'EEXIST' || error.code === 'ENOTEMPTY') {
        requireEvidence(false, 'DISCLOSURE_OUTPUT', 'Disclosure output directory already exists', { root });
      }
      throw error;
    }
    return { root, digest: sha256(envelope), pages: pageDigests.length };
  } catch (error) {
    await rm(staging, { recursive: true, force: true });
    throw error;
  }
}

function validateEnvelope(item) {
  requireEvidence(item?.format === BUNDLE_FORMAT, 'DISCLOSURE_FORMAT', 'Not a Lensline disclosure envelope');
  const body = item.body;
  requireEvidence(
    body && typeof body.evidence?.sourceDigest === 'string'
      && SHA256.test(body.evidence.sourceDigest)
      && typeof body.evidence.session === 'string'
      && typeof body.evidence.workload === 'string'
      && body.evidence.clock === 'monotonic-ns'
      && Array.isArray(body.authorization?.components)
      && body.authorization.components.length > 0
      && typeof body.authorization.window?.fromNs === 'string'
      && typeof body.authorization.window?.toNs === 'string'
      && Array.isArray(body.pages) && body.pages.length > 0
      && Array.isArray(body.metrics) && Array.isArray(body.diagnostics)
      && Array.isArray(body.mappings) && Array.isArray(body.lanes),
    'DISCLOSURE_FORMAT', 'Disclosure envelope is missing required sections',
  );
  requireEvidence(
    body.pages.every((row, index) =>
      row.page === index + 1 && SHA256.test(row.digest) && row.calls >= 1),
    'DISCLOSURE_FORMAT', 'Envelope page digest table is not a contiguous page range',
  );
  const manifestTotal = body.pages.reduce((sum, row) => sum + row.calls, 0);
  requireEvidence(
    body.manifest.totalCalls === manifestTotal
      && body.manifest.pages.length === body.pages.length
      && body.manifest.pages.every((row, index) =>
        row.page === index + 1 && row.calls === body.pages[index].calls),
    'DISCLOSURE_FORMAT', 'Disclosure manifest disagrees with its page digest table',
  );
  return body;
}

async function readJson(path) {
  const bytes = await readBoundedFile(path, MAX_BUNDLE_BYTES);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    requireEvidence(false, 'DISCLOSURE_FORMAT', 'Disclosure file is not UTF-8 JSON', { path });
  }
}

const PAGE_READ_FAILURES = new Set([
  'ENOENT', 'DISCLOSURE_FORMAT', 'FILE_SIZE', 'FILE_TYPE', 'FILE_CHANGED',
]);

export async function readBundle(root) {
  const envelopeRaw = await readJson(join(root, ENVELOPE_NAME));
  const body = validateEnvelope(envelopeRaw);
  const envelopeDigest = sha256(canonical({ format: BUNDLE_FORMAT, body }));
  let entries;
  try {
    entries = await readdir(root, { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT') requireEvidence(false, 'DISCLOSURE_MISSING', 'Disclosure directory is gone');
    throw error;
  }
  const pageFiles = entries
    .filter(entry => entry.isFile() && PAGE_PATTERN.test(entry.name))
    .map(entry => entry.name)
    .sort();
  const pages = [];
  const problems = [];
  for (const expected of body.pages) {
    const name = pageName(expected.page);
    const file = join(root, name);
    let page;
    try {
      page = await readJson(file);
    } catch (error) {
      if (error.code === 'ENOENT') {
        problems.push({ page: expected.page, code: 'DISCLOSURE_PAGE_MISSING' });
        continue;
      }
      if (PAGE_READ_FAILURES.has(error.code)) {
        problems.push({ page: expected.page, code: 'DISCLOSURE_PAGE_FORMAT' });
        continue;
      }
      throw error;
    }
    const content = canonical({ format: PAGE_FORMAT, page: page.page, items: page.items });
    if (page.format !== PAGE_FORMAT || page.page !== expected.page
      || sha256(content) !== expected.digest || page.items?.length !== expected.calls) {
      problems.push({ page: expected.page, code: 'DISCLOSURE_PAGE_DIGEST' });
      continue;
    }
    pages.push(page);
  }
  const declaredNames = new Set(body.pages.map(row => pageName(row.page)));
  for (const name of pageFiles) {
    if (!declaredNames.has(name)) {
      problems.push({ page: null, code: 'DISCLOSURE_PAGE_UNDECLARED', name });
    }
  }
  return { root, digest: envelopeDigest, body, pages, problems };
}

import { requireEvidence } from '../errors.js';
import { meanDifference } from '../report/metrics.js';

function ordered(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function redactionTotal(body) {
  return body.redaction.callsByReason.reduce((sum, row) => sum + row.calls, 0);
}

function metricsIndex(body) {
  const index = new Map();
  for (const metric of body.metrics) {
    index.set(JSON.stringify([metric.component, metric.symbol]), metric);
  }
  return index;
}

function comparePair(before, after, { scopeLimited, baseRedactions, candidateRedactions }) {
  if (!before || !after) {
    if (scopeLimited) return { status: 'scope-limited' };
    const survivor = before ?? after;
    if (!survivor.complete) return { status: 'evidence-limited' };
    const redacted = before ? candidateRedactions : baseRedactions;
    return { status: redacted > 0 ? 'evidence-limited' : 'not-observed-in-window' };
  }
  const identity = { component: before.component, symbol: before.symbol };
  if (scopeLimited) return { ...identity, status: 'scope-limited' };
  if (!before.complete || !after.complete) return { ...identity, status: 'evidence-limited' };
  const result = {
    ...identity,
    status: 'comparable',
    meanInclusiveDelta: meanDifference(before, after, 'inclusiveNs'),
  };
  if (!before.exclusiveLimited && !after.exclusiveLimited) {
    result.meanExclusiveDelta = meanDifference(before, after, 'exclusiveNs');
  } else {
    result.exclusiveStatus = 'evidence-limited';
  }
  return result;
}

export function compareDisclosures(baselineBundle, candidateBundle) {
  const baseline = baselineBundle.body;
  const candidate = candidateBundle.body;
  requireEvidence(
    baseline.evidence.workload === candidate.evidence.workload
      && baseline.evidence.clock === candidate.evidence.clock,
    'DISCLOSURE_CONTEXT', 'Both disclosures need the same workload and clock contract',
  );
  const baseComponents = new Set(baseline.authorization.components);
  const candidateComponents = new Set(candidate.authorization.components);
  const commonComponents = [...baseComponents].filter(component => candidateComponents.has(component))
    .sort(ordered);
  const onlyInBaseline = [...baseComponents]
    .filter(component => !candidateComponents.has(component)).sort(ordered);
  const onlyInCandidate = [...candidateComponents]
    .filter(component => !baseComponents.has(component)).sort(ordered);
  const baseWindow = baseline.authorization.window;
  const candidateWindow = candidate.authorization.window;
  const sameWindow = baseWindow.fromNs === candidateWindow.fromNs && baseWindow.toNs === candidateWindow.toNs;
  const scopeLimited = onlyInBaseline.length > 0 || onlyInCandidate.length > 0 || !sameWindow;

  const baseIndex = metricsIndex(baseline);
  const candidateIndex = metricsIndex(candidate);
  const keys = new Set([...baseIndex.keys(), ...candidateIndex.keys()]);
  const groups = [...keys].sort(ordered).map(key => {
    const [component, symbol] = JSON.parse(key);
    if (!baseComponents.has(component) || !candidateComponents.has(component)) {
      return { component, symbol, status: 'outside-authorization' };
    }
    return comparePair(baseIndex.get(key), candidateIndex.get(key), {
      scopeLimited,
      baseRedactions: redactionTotal(baseline),
      candidateRedactions: redactionTotal(candidate),
    });
  });
  return {
    workload: baseline.evidence.workload,
    clock: baseline.evidence.clock,
    baseline: {
      session: baseline.evidence.session,
      envelopeDigest: baselineBundle.digest,
      authorization: baseline.authorization,
      coverage: baseline.coverage,
      redactedCalls: redactionTotal(baseline),
    },
    candidate: {
      session: candidate.evidence.session,
      envelopeDigest: candidateBundle.digest,
      authorization: candidate.authorization,
      coverage: candidate.coverage,
      redactedCalls: redactionTotal(candidate),
    },
    scope: {
      commonComponents,
      onlyInBaseline,
      onlyInCandidate,
      sameWindow,
      limited: scopeLimited,
    },
    groups,
  };
}

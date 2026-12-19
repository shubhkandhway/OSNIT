import type {
  CorrelationGraphResult,
  EntityResolutionCandidate,
  InvestigationResult,
  QualityAssessment,
  QualityWarning,
} from '../../src/types/osint.ts';

const STALE_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000;

export function assessIntelligenceQuality(params: {
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
  resolutionCandidates: EntityResolutionCandidate[];
}): QualityAssessment {
  const { investigations, graphs, resolutionCandidates } = params;
  const warnings: QualityWarning[] = [];
  const now = Date.now();

  let duplicateCount = 0;
  let conflictCount = 0;
  let staleCount = 0;
  let unverifiedCount = 0;
  let missingSourceCount = 0;

  // 1. Duplicate targets
  const countsByTarget = new Map<string, number>();
  for (const inv of investigations) {
    const key = `${inv.targetType}:${inv.normalizedTarget.toLowerCase()}`;
    countsByTarget.set(key, (countsByTarget.get(key) || 0) + 1);
  }
  for (const [key, count] of countsByTarget.entries()) {
    if (count > 1) {
      duplicateCount += count - 1;
      warnings.push({
        id: `q-dup-${key}`,
        type: 'duplicate_target',
        severity: 'info',
        title: `Duplicate Target Scans (${count}x)`,
        description: `"${key}" appears ${count} times across session/saved records. Consider archiving older snapshots or running Historical Diff.`,
        affectedTarget: key,
        recommendation: 'Consolidate into an Investigation Case and compare timestamps in Historical Diff.',
      });
    }
  }

  // 2. Stale observations (>7 days) & missing/unavailable sources & unverified username checks
  for (const inv of investigations) {
    const ageMs = now - new Date(inv.executedAt).getTime();
    if (Number.isFinite(ageMs) && ageMs > STALE_THRESHOLD_MS) {
      staleCount += 1;
      warnings.push({
        id: `q-stale-${inv.id}`,
        type: 'stale_observation',
        severity: 'warning',
        title: `Stale Telemetry (> 7 Days Old)`,
        description: `Investigation for "${inv.normalizedTarget}" was collected on ${inv.executedAt.slice(0, 10)}. DNS, TLS, and profile states may have changed.`,
        affectedTarget: inv.normalizedTarget,
        recommendation: 'Re-run live check or attach a Monitoring Watch for automated diff detection.',
      });
    }

    const unavailSources = inv.sources.filter((s) => s.status === 'unavailable');
    if (unavailSources.length > 0) {
      missingSourceCount += unavailSources.length;
      warnings.push({
        id: `q-missing-${inv.id}`,
        type: 'missing_source',
        severity: unavailSources.length >= 3 ? 'warning' : 'info',
        title: `${unavailSources.length} Unavailable Source(s) on ${inv.normalizedTarget}`,
        description: `Sources unavailable or rate-limited: ${unavailSources
          .slice(0, 4)
          .map((s) => s.name)
          .join(', ')}${unavailSources.length > 4 ? ` (+${unavailSources.length - 4} more)` : ''}.`,
        affectedTarget: inv.normalizedTarget,
        recommendation: 'Inspect Source Management for adapter status or retry outside rate-limit windows.',
      });
    }

    if (inv.module.type === 'username') {
      const restrictedOrUnverified = inv.module.data.platforms.filter(
        (p) => p.status === 'restricted' || p.status === 'unverified'
      );
      if (restrictedOrUnverified.length > 0) {
        unverifiedCount += restrictedOrUnverified.length;
        warnings.push({
          id: `q-unverified-${inv.id}`,
          type: 'unverified_match',
          severity: 'info',
          title: `${restrictedOrUnverified.length} Restricted/Unverified Platform(s) for @${inv.module.data.normalizedUsername}`,
          description: `Login-walled or rate-limited platforms (${restrictedOrUnverified
            .slice(0, 4)
            .map((p) => p.platform)
            .join(', ')}) cannot be verified without violating public-only OSINT boundaries.`,
          affectedTarget: inv.normalizedTarget,
          recommendation: 'Do not infer presence from HTTP 200 shells or login redirects.',
        });
      }
    }
  }

  // 3. Conflicting observations & unsupported attribution in graphs and entity resolution
  for (const graph of graphs) {
    for (const conflict of graph.conflicts) {
      conflictCount += 1;
      warnings.push({
        id: `q-conflict-${conflict.id}`,
        type: 'conflicting_observation',
        severity: 'warning',
        title: conflict.title,
        description: conflict.description,
        affectedTarget: graph.objective,
        recommendation: 'Review Evidence Centre side-by-side comparison before confirming attribution.',
      });
    }
  }

  for (const cand of resolutionCandidates) {
    if (cand.conflictingSignals.length > 0 && cand.status !== 'confirmed' && cand.status !== 'rejected') {
      if (cand.matchType === 'normalized_handle') {
        warnings.push({
          id: `q-attr-${cand.id}`,
          type: 'unsupported_attribution',
          severity: 'warning',
          title: `Unconfirmed Cross-Platform Handle Reuse`,
          description: `${cand.leftEntityLabel} ↔ ${cand.rightEntityLabel}: ${cand.conflictingSignals[0]}`,
          affectedTarget: cand.leftEntityLabel,
          recommendation: 'Confirm via verified profile backlinks or shared domain verification before merging.',
        });
      }
    }
  }

  const penalty =
    conflictCount * 10 + staleCount * 6 + Math.min(20, missingSourceCount * 2) + Math.min(15, duplicateCount * 3);
  const overallHealthScore = Math.max(25, Math.min(100, 100 - penalty));

  return {
    generatedAt: new Date().toISOString(),
    overallHealthScore,
    duplicateCount,
    conflictCount,
    staleCount,
    unverifiedCount,
    missingSourceCount,
    warnings: warnings.slice(0, 40),
  };
}

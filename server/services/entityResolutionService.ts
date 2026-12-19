import crypto from 'node:crypto';
import type {
  CorrelationGraphResult,
  EntityResolutionCandidate,
  EvidenceItem,
  InvestigationResult,
  UsernamePlatformResult,
} from '../../src/types/osint.ts';

function normalizeUrlHost(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return null;
  }
}

export function buildEntityResolutionCandidates(params: {
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
  evidence: EvidenceItem[];
}): EntityResolutionCandidate[] {
  const { investigations, graphs, evidence } = params;
  const candidateMap = new Map<string, EntityResolutionCandidate>();

  const makeId = (left: string, right: string, matchType: string) =>
    `RES-${crypto.createHash('sha256').update(`${left}|${right}|${matchType}`).digest('hex').slice(0, 10).toUpperCase()}`;

  const findEvIds = (needle: string): string[] =>
    evidence
      .filter(
        (e) =>
          e.indicator.toLowerCase().includes(needle.toLowerCase()) ||
          e.rawExcerpt.toLowerCase().includes(needle.toLowerCase())
      )
      .slice(0, 5)
      .map((e) => e.id);

  // 1. Exact duplicate / corroborated domain/IP/email investigations
  const targetGroups = new Map<string, InvestigationResult[]>();
  for (const inv of investigations) {
    const key = `${inv.targetType}:${inv.normalizedTarget.toLowerCase()}`;
    const arr = targetGroups.get(key) || [];
    arr.push(inv);
    targetGroups.set(key, arr);
  }
  for (const [key, list] of targetGroups.entries()) {
    if (list.length >= 2) {
      const sample = list[0];
      const id = makeId(key, 'multi-scan', 'exact_identifier');
      candidateMap.set(id, {
        id,
        leftEntityLabel: `${sample.normalizedTarget} (${list[0].executedAt.slice(0, 10)})`,
        leftEntityType: sample.targetType,
        rightEntityLabel: `${sample.normalizedTarget} (${list[list.length - 1].executedAt.slice(0, 10)})`,
        rightEntityType: sample.targetType,
        matchType: 'exact_identifier',
        status: 'confirmed',
        recommendedStatus: 'confirmed',
        confidenceScore: 98,
        supportingEvidenceIds: findEvIds(sample.normalizedTarget),
        supportingEvidenceSummary: `Identical normalized ${sample.targetType} identifier observed across ${list.length} investigation runs.`,
        conflictingSignals: [],
        rationale: 'Exact canonical target match across independent OSINT collection runs.',
      });
    }
  }

  // 2. Profile backlink corroboration (social profile bio/website links -> investigated domain/URL)
  const domains = new Set<string>();
  const verifiedProfiles: Array<{ username: string; platform: UsernamePlatformResult }> = [];
  for (const inv of investigations) {
    if (inv.module.type === 'domain') domains.add(inv.module.data.domain.toLowerCase().replace(/^www\./, ''));
    if (inv.module.type === 'url') domains.add(inv.module.data.hostname.toLowerCase().replace(/^www\./, ''));
    if (inv.module.type === 'email') domains.add(inv.module.data.domain.toLowerCase().replace(/^www\./, ''));
    if (inv.module.type === 'username') {
      for (const p of inv.module.data.platforms) {
        if (p.status === 'found') {
          verifiedProfiles.push({ username: inv.module.data.normalizedUsername, platform: p });
        }
      }
    }
  }

  for (const vp of verifiedProfiles) {
    const links = vp.platform.public_profile_data?.website_links?.length
      ? vp.platform.public_profile_data.website_links
      : vp.platform.extractedLinks;

    for (const link of links) {
      const host = normalizeUrlHost(link);
      if (host && domains.has(host)) {
        const left = `${vp.platform.platform}: @${vp.username}`;
        const right = host;
        const id = makeId(left, right, 'profile_backlink');
        if (!candidateMap.has(id)) {
          candidateMap.set(id, {
            id,
            leftEntityLabel: left,
            leftEntityType: 'social_profile',
            rightEntityLabel: right,
            rightEntityType: 'domain',
            matchType: 'profile_backlink',
            status: 'strong_candidate',
            recommendedStatus: 'strong_candidate',
            confidenceScore: 84,
            supportingEvidenceIds: findEvIds(vp.username),
            supportingEvidenceSummary: `Verified ${vp.platform.platform} profile explicitly publishes public link to ${link}.`,
            conflictingSignals: [
              'A backlink on a public profile shows claimed affiliation; confirm bidirectional domain verification (e.g. DNS TXT or official domain link back) before confirmed attribution.',
            ],
            rationale: 'Direct public website URL extracted from verified profile metadata matches investigated domain.',
          });
        }
      }
    }
  }

  // 3. Shared username across platforms -> ALWAYS 'possible' or 'insufficient', NEVER auto-confirmed
  const handleGroups = new Map<string, UsernamePlatformResult[]>();
  for (const vp of verifiedProfiles) {
    const key = vp.username.toLowerCase();
    const list = handleGroups.get(key) || [];
    if (!list.some((existing) => existing.platformId === vp.platform.platformId)) {
      list.push(vp.platform);
      handleGroups.set(key, list);
    }
  }

  for (const [handle, matches] of handleGroups.entries()) {
    if (matches.length >= 2) {
      const distinctNames = [
        ...new Set(
          matches
            .map((m) => m.displayName?.trim().toLowerCase())
            .filter((n): n is string => Boolean(n && n !== handle))
        ),
      ];
      const hasDivergentNames = distinctNames.length >= 2;
      const first = matches[0];
      const second = matches[1];
      const left = `${first.platform}: @${handle}`;
      const right = `${second.platform}: @${handle}`;
      const id = makeId(left, right, 'normalized_handle');
      candidateMap.set(id, {
        id,
        leftEntityLabel: left,
        leftEntityType: 'social_profile',
        rightEntityLabel: `${right}${matches.length > 2 ? ` (+${matches.length - 2} more)` : ''}`,
        rightEntityType: 'social_profile',
        matchType: 'normalized_handle',
        status: hasDivergentNames ? 'insufficient' : 'possible',
        recommendedStatus: hasDivergentNames ? 'insufficient' : 'possible',
        confidenceScore: hasDivergentNames ? 32 : 52,
        supportingEvidenceIds: findEvIds(handle),
        supportingEvidenceSummary: `Identical handle "@${handle}" found on ${matches.map((m) => m.platform).join(', ')}.`,
        conflictingSignals: hasDivergentNames
          ? [
              `Distinct display names observed (${distinctNames.slice(0, 4).join(' vs ')}) — likely unrelated account holders using the same common handle.`,
            ]
          : [
              'Matching usernames across independent platforms do NOT prove the same operator controls both accounts without shared links, keys, or corroborated metadata.',
            ],
        rationale:
          'Never auto-merge identities by handle match alone; requires analyst review or external corroboration.',
      });
    }
  }

  // 4. Graph shared infrastructure candidates
  for (const graph of graphs) {
    for (const edge of graph.edges) {
      if (
        edge.relationshipType === 'shares_ip' ||
        edge.relationshipType === 'shares_nameserver' ||
        edge.relationshipType === 'shares_mx' ||
        edge.relationshipType === 'shares_tls_san'
      ) {
        const src = graph.nodes.find((n) => n.id === edge.source);
        const tgt = graph.nodes.find((n) => n.id === edge.target);
        if (!src || !tgt) continue;
        const id = makeId(src.label, tgt.label, 'shared_infrastructure');
        if (!candidateMap.has(id)) {
          const isTls = edge.relationshipType === 'shares_tls_san';
          candidateMap.set(id, {
            id,
            leftEntityLabel: src.label,
            leftEntityType: src.type,
            rightEntityLabel: tgt.label,
            rightEntityType: tgt.type,
            matchType: 'shared_infrastructure',
            status: isTls ? 'strong_candidate' : 'possible',
            recommendedStatus: isTls ? 'strong_candidate' : 'possible',
            confidenceScore: edge.confidenceScore,
            supportingEvidenceIds: findEvIds(tgt.label),
            supportingEvidenceSummary: edge.evidence,
            conflictingSignals: isTls
              ? []
              : ['Shared IP/NS/MX infrastructure may reflect multi-tenant CDN, cloud hosting, or mail providers rather than single ownership.'],
            rationale: edge.explanation,
          });
        }
      }
    }
  }

  return [...candidateMap.values()].sort((a, b) => b.confidenceScore - a.confidenceScore);
}

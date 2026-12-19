import crypto from 'node:crypto';
import type { HistoricalDiffItem, TargetType } from '../../src/types/osint.ts';
import { analyzeDomain } from './domainService.ts';
import { analyzeEmail } from './emailService.ts';
import { compareStructuredSnapshots } from './historicalService.ts';
import { analyzeIp } from './ipService.ts';
import { analyzeUrl } from './urlService.ts';
import { analyzeUsername } from './usernameService.ts';

export interface MonitoringCheckOutcome {
  checkedAt: string;
  target: string;
  targetType: TargetType;
  currentHash: string;
  currentSummary: string;
  currentSnapshotJson: string;
  changed: boolean;
  changes: HistoricalDiffItem[];
  severity: 'info' | 'warning' | 'critical';
  diffSummary: string;
}

export async function runMonitoringCheck(params: {
  target: string;
  targetType: TargetType;
  previousSnapshotJson?: string | null;
  previousHash?: string | null;
}): Promise<MonitoringCheckOutcome> {
  const { target, targetType, previousSnapshotJson, previousHash } = params;
  const checkedAt = new Date().toISOString();

  let snapshotObj: Record<string, unknown> = {};
  let summary = '';

  if (targetType === 'domain') {
    const res = await analyzeDomain(target);
    snapshotObj = {
      a: res.data.dns.a,
      aaaa: res.data.dns.aaaa,
      mx: res.data.dns.mx.map((m) => m.exchange),
      ns: res.data.dns.ns,
      spf: res.data.dns.spfRecord,
      dmarc: res.data.dns.dmarcRecord,
      sslIssuer: res.data.ssl.issuer,
      sslValidTo: res.data.ssl.validTo,
      rdapUpdated: res.data.rdap.updatedDate,
      subdomainsCount: res.data.ctLogs?.uniqueSubdomains.length ?? 0,
    };
    summary = `A=[${res.data.dns.a.join(',') || 'none'}], MX=${res.data.dns.mx.length}, SSL=${
      res.data.ssl.issuer || 'unavailable'
    }`;
  } else if (targetType === 'ip') {
    const res = await analyzeIp(target);
    snapshotObj = {
      asn: res.data.network.asn,
      org: res.data.network.org,
      cidr: res.data.network.cidr,
      ptr: res.data.reverseDns,
      country: res.data.geolocation.country,
      city: res.data.geolocation.city,
    };
    summary = `${res.data.network.asn || 'No ASN'} · ${res.data.geolocation.city || 'Unknown'}, ${
      res.data.geolocation.country || 'Unknown'
    }`;
  } else if (targetType === 'url') {
    const res = await analyzeUrl(target);
    snapshotObj = {
      statusCode: res.data.httpInspection.statusCode,
      finalUrl: res.data.finalUrl,
      contentSha256: res.data.httpInspection.contentSha256,
      pageTitle: res.data.httpInspection.pageTitle,
      openPhish: res.data.threatIntel.urlhausStatus,
    };
    summary = `HTTP ${res.data.httpInspection.statusCode ?? 'n/a'} · Hash ${
      res.data.httpInspection.contentSha256?.slice(0, 12) || 'n/a'
    } · OpenPhish=${res.data.threatIntel.urlhausStatus}`;
  } else if (targetType === 'email') {
    const res = await analyzeEmail(target);
    snapshotObj = {
      disposable: res.data.isDisposable,
      hasMx: res.data.mailPosture.hasMx,
      mxHosts: res.data.mailPosture.mxRecords.map((m) => m.exchange),
      spf: res.data.mailPosture.spfPolicy,
      dmarc: res.data.mailPosture.dmarcPolicy,
      gravatarExists: res.data.publicGravatar.exists,
    };
    summary = res.data.domainPostureSummary || target;
  } else {
    const res = await analyzeUsername(target, undefined, { scope: 'standard', refresh: true });
    const found = res.data.platforms.filter((p) => p.status === 'found');
    snapshotObj = {
      foundPlatforms: found.map((p) => p.platformId).sort(),
      displayNames: found.map((p) => `${p.platformId}:${p.displayName || ''}`).sort(),
      extractedLinks: found.flatMap((p) => p.extractedLinks).sort(),
    };
    summary = `${found.length} verified profile(s): ${found.map((p) => p.platform).join(', ') || 'none'}`;
  }

  const currentSnapshotJson = JSON.stringify(snapshotObj);
  const currentHash = crypto.createHash('sha256').update(currentSnapshotJson).digest('hex');

  let changes: HistoricalDiffItem[] = [];
  let changed = false;

  if (previousSnapshotJson) {
    try {
      const prevObj = JSON.parse(previousSnapshotJson) as Record<string, unknown>;
      changes = compareStructuredSnapshots(prevObj, snapshotObj);
      changed = changes.length > 0;
    } catch {
      changed = Boolean(previousHash && previousHash !== currentHash);
    }
  } else if (previousHash && previousHash !== currentHash) {
    changed = true;
  }

  let severity: 'info' | 'warning' | 'critical' = 'info';
  if (changed) {
    const highRiskKeys = changes.some(
      (c) =>
        c.field === 'openPhish' ||
        c.field === 'disposable' ||
        c.field === 'sslIssuer' ||
        c.field === 'a' ||
        c.field === 'mx'
    );
    severity =
      changes.some((c) => c.field === 'openPhish' && c.currentValue.includes('listed'))
        ? 'critical'
        : highRiskKeys
        ? 'warning'
        : 'info';
  }

  const diffSummary = !previousSnapshotJson
    ? `Baseline snapshot recorded (${currentHash.slice(0, 12)}).`
    : changed
    ? `Detected ${changes.length} structural change(s): ${changes
        .slice(0, 4)
        .map((c) => c.field)
        .join(', ')}.`
    : 'No observable state changes detected since previous check.';

  return {
    checkedAt,
    target,
    targetType,
    currentHash,
    currentSummary: summary,
    currentSnapshotJson,
    changed,
    changes,
    severity,
    diffSummary,
  };
}

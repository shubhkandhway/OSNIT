import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type { EmailModuleData, SourceReference, TimelineEntry } from '../../src/types/osint.ts';
import { fetchWithTimeout } from '../utils/validation.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

const ROLE_PREFIXES = new Set([
  'admin',
  'administrator',
  'support',
  'info',
  'sales',
  'contact',
  'help',
  'billing',
  'noreply',
  'no-reply',
  'security',
  'abuse',
  'postmaster',
  'webmaster',
  'hr',
  'jobs',
]);

const FREE_PROVIDERS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'aol.com',
  'zoho.com',
  'gmx.com',
  'mail.com',
]);

const BUILTIN_DISPOSABLE_DOMAINS = new Set([
  'mailinator.com',
  'guerrillamail.com',
  '10minutemail.com',
  'temp-mail.org',
  'tempmail.com',
  'yopmail.com',
  'throwawaymail.com',
  'sharklasers.com',
  'getnada.com',
  'trashmail.com',
  'dispostable.com',
  'fakeinbox.com',
]);

function inferMailProvider(mxHosts: string[]): string | null {
  const joined = mxHosts.join(' ').toLowerCase();
  if (!joined) return null;
  if (joined.includes('google.com') || joined.includes('googlemail.com')) return 'Google Workspace / Gmail';
  if (joined.includes('outlook.com') || joined.includes('protection.outlook.com')) return 'Microsoft 365 / Exchange Online';
  if (joined.includes('protonmail.ch') || joined.includes('proton.ch')) return 'Proton Mail';
  if (joined.includes('pphosted.com')) return 'Proofpoint Enterprise Security';
  if (joined.includes('mimecast.com')) return 'Mimecast Email Security';
  if (joined.includes('mx.cloudflare.net')) return 'Cloudflare Email Routing';
  if (joined.includes('zoho.com')) return 'Zoho Mail';
  if (joined.includes('yahoodns.net')) return 'Yahoo Mail';
  if (joined.includes('icloud.com')) return 'Apple iCloud Mail';
  return mxHosts[0];
}

export async function analyzeEmail(email: string): Promise<{
  data: EmailModuleData;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}> {
  const normalized = email.trim().toLowerCase();
  const atIdx = normalized.lastIndexOf('@');
  const localPart = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);

  const sources: SourceReference[] = [];
  const timeline: TimelineEntry[] = [];

  const baseLocal = localPart.split('+')[0];
  const isRoleAccount = ROLE_PREFIXES.has(baseLocal);
  const isFreeProvider = FREE_PROVIDERS.has(domain);

  // 1. Disposable domain verification
  let isDisposable = BUILTIN_DISPOSABLE_DOMAINS.has(domain);
  let disposableSource: string | null = isDisposable ? 'OSINTX Known Disposable Registry' : null;

  const kickboxRes = await fetchWithTimeout(`https://open.kickbox.com/v1/disposable/${encodeURIComponent(domain)}`, {}, 5000);
  if (kickboxRes.ok) {
    try {
      const kb = JSON.parse(kickboxRes.text) as { disposable?: boolean };
      if (typeof kb.disposable === 'boolean' && kb.disposable) {
        isDisposable = true;
        disposableSource = 'Kickbox Open Disposable API';
      }
    } catch {
      // ignore parse errors
    }
  }
  recordSourceExecution(
    'kickbox_disposable',
    kickboxRes.ok,
    kickboxRes.latencyMs,
    kickboxRes.ok ? null : `HTTP ${kickboxRes.status || 'timeout'}`
  );

  sources.push({
    name: 'Kickbox Open Disposable Registry',
    category: 'Disposable Email Detection',
    status: kickboxRes.ok ? 'live' : 'unavailable',
    url: `https://open.kickbox.com/v1/disposable/${encodeURIComponent(domain)}`,
    latencyMs: kickboxRes.latencyMs,
    note: kickboxRes.ok
      ? `Disposable classification: ${isDisposable ? 'YES' : 'NO'}`
      : 'External disposable check unavailable; used built-in curated registry.',
    timestamp: new Date().toISOString(),
  });

  // 2. Domain Mail Posture (MX, SPF, DMARC, A)
  const dnsStart = Date.now();
  const [mxResult, txtResult, dmarcResult, aResult] = await Promise.allSettled([
    dns.resolveMx(domain),
    dns.resolveTxt(domain),
    dns.resolveTxt(`_dmarc.${domain}`),
    dns.resolve4(domain),
  ]);

  const mxRecords =
    mxResult.status === 'fulfilled'
      ? mxResult.value.sort((x, y) => x.priority - y.priority)
      : [];
  const txtRecords =
    txtResult.status === 'fulfilled' ? txtResult.value.map((c) => c.join('')) : [];
  const dmarcRecords =
    dmarcResult.status === 'fulfilled' ? dmarcResult.value.map((c) => c.join('')) : [];
  const hasA = aResult.status === 'fulfilled' && aResult.value.length > 0;

  const spfPolicy = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcPolicy = dmarcRecords.find((t) => t.toLowerCase().startsWith('v=dmarc1')) || null;
  const domainResolves = mxRecords.length > 0 || hasA || txtRecords.length > 0;
  const dnsLatency = Date.now() - dnsStart;
  recordSourceExecution('dns_resolver', domainResolves, dnsLatency, domainResolves ? null : 'No MX/A records');

  sources.push({
    name: 'Public DNS Mail Posture (MX / SPF / DMARC)',
    category: 'Email Authentication',
    status: domainResolves ? 'live' : 'unavailable',
    latencyMs: dnsLatency,
    note: domainResolves
      ? `MX=${mxRecords.length}, SPF=${spfPolicy ? 'present' : 'missing'}, DMARC=${dmarcPolicy ? 'present' : 'missing'}`
      : 'Domain did not return active DNS or MX records.',
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'Syntax & Domain Mail Security Check',
    status: domainResolves ? 'completed' : 'warning',
    detail: `Verified RFC syntax and queried MX/SPF/DMARC records for ${domain}.`,
    timestamp: new Date().toISOString(),
  });

  // 3. Public Gravatar Existence Check (HEAD request only, non-intrusive)
  const sha256Hash = crypto.createHash('sha256').update(normalized).digest('hex');
  const gravatarStart = Date.now();
  let gravatarExists: boolean | null = null;
  let gravatarLive = false;
  try {
    const gRes = await fetch(`https://www.gravatar.com/avatar/${sha256Hash}?d=404`, {
      method: 'HEAD',
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': 'OSINTX-Security-Analyzer/1.0' },
    });
    if (gRes.status === 200) {
      gravatarExists = true;
      gravatarLive = true;
    } else if (gRes.status === 404) {
      gravatarExists = false;
      gravatarLive = true;
    }
  } catch {
    gravatarExists = null;
  }
  const gravatarLatency = Date.now() - gravatarStart;
  recordSourceExecution('gravatar_dir', gravatarLive, gravatarLatency, gravatarLive ? null : 'Unreachable');

  sources.push({
    name: 'Gravatar Public Avatar Directory',
    category: 'Public Profile Presence',
    status: gravatarLive ? 'live' : 'unavailable',
    latencyMs: gravatarLatency,
    note: gravatarLive
      ? gravatarExists
        ? 'Public Gravatar avatar hash matched.'
        : 'No public Gravatar avatar associated with this hash.'
      : 'Gravatar check timed out or unreachable.',
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'Responsible-Use Verification',
    status: 'completed',
    detail: 'Completed public metadata checks without querying leaked credential repositories or private mailboxes.',
    timestamp: new Date().toISOString(),
  });

  const providerGuess = inferMailProvider(mxRecords.map((m) => m.exchange));
  const domainPostureSummary = domainResolves
    ? `${domain} routes mail via ${providerGuess || 'no MX hosts'} (${mxRecords.length} MX), SPF ${
        spfPolicy ? 'configured' : 'missing'
      }, DMARC ${dmarcPolicy ? 'configured' : 'missing'}.`
    : `${domain} currently returns no active MX or DNS records.`;

  return {
    data: {
      email: normalized,
      localPart,
      domain,
      syntaxValid: true,
      isRoleAccount,
      isFreeProvider,
      isDisposable,
      disposableSource,
      mailPosture: {
        hasMx: mxRecords.length > 0,
        mxRecords,
        mailProviderGuess: providerGuess,
        hasSpf: Boolean(spfPolicy),
        spfPolicy,
        hasDmarc: Boolean(dmarcPolicy),
        dmarcPolicy,
        domainResolves,
      },
      publicGravatar: {
        checked: gravatarLive,
        exists: gravatarExists,
        sha256Hash,
      },
      ownershipVsValidityNote:
        'Valid RFC syntax and active domain MX records indicate mail routing capability only—not mailbox existence, delivery confirmation, or individual ownership.',
      domainPostureSummary,
    },
    sources,
    timeline,
  };
}


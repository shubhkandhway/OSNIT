import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { SourceReference, TimelineEntry, UrlModuleData } from '../../src/types/osint.ts';
import { fetchWithTimeout, resolveAndVerifyPublicHost } from '../utils/validation.ts';
import { recordSourceExecution } from './sourceRegistry.ts';
import { checkOpenPhishFeed } from './threatFeed.ts';

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
]);

const MAX_BODY_INSPECT_BYTES = 262_144;

function decodeSafeHtmlEntities(raw: string): string {
  return raw
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function extractSafeMetadata(htmlText: string): { pageTitle: string | null; metaDescription: string | null } {
  const titleMatch = htmlText.match(/<title[^>]*>([\s\S]{1,300}?)<\/title>/i);
  const pageTitle = titleMatch ? decodeSafeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, '')).slice(0, 200) : null;

  const metaMatch =
    htmlText.match(/<meta[^>]+name=["']description["'][^>]+content=["']([\s\S]{1,400}?)["'][^>]*>/i) ||
    htmlText.match(/<meta[^>]+content=["']([\s\S]{1,400}?)["'][^>]+name=["']description["'][^>]*>/i);
  const metaDescription = metaMatch
    ? decodeSafeHtmlEntities(metaMatch[1].replace(/<[^>]+>/g, '')).slice(0, 320)
    : null;

  return { pageTitle: pageTitle || null, metaDescription: metaDescription || null };
}

async function readBoundedBodyFingerprint(
  response: Response,
  contentType: string | null
): Promise<{ sha256: string | null; bytes: number; pageTitle: string | null; metaDescription: string | null }> {
  if (!response.body) {
    return { sha256: null, bytes: 0, pageTitle: null, metaDescription: null };
  }
  const reader = response.body.getReader();
  const hasher = crypto.createHash('sha256');
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (totalBytes < MAX_BODY_INSPECT_BYTES) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = MAX_BODY_INSPECT_BYTES - totalBytes;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      hasher.update(slice);
      chunks.push(slice);
      totalBytes += slice.byteLength;
      if (value.byteLength > remaining) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }

  if (totalBytes === 0) {
    return { sha256: null, bytes: 0, pageTitle: null, metaDescription: null };
  }

  const sha256 = hasher.digest('hex');
  const isTextLike = !contentType || /text\/|html|xml|json/i.test(contentType);
  if (!isTextLike) {
    return { sha256, bytes: totalBytes, pageTitle: null, metaDescription: null };
  }

  const combined = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
  const { pageTitle, metaDescription } = extractSafeMetadata(combined);
  return { sha256, bytes: totalBytes, pageTitle, metaDescription };
}

async function checkHostTlsValid(hostname: string): Promise<boolean | null> {
  const check = await resolveAndVerifyPublicHost(hostname);
  if (!check.safe) return null;

  return new Promise((resolve) => {
    let done = false;
    const finish = (val: boolean | null) => {
      if (!done) {
        done = true;
        resolve(val);
      }
    };
    const socket = tls.connect(
      {
        host: check.ips[0],
        port: 443,
        servername: hostname,
        rejectUnauthorized: true,
        timeout: 4500,
      },
      () => {
        socket.end();
        finish(true);
      }
    );
    socket.on('error', () => {
      socket.destroy();
      finish(false);
    });
    socket.on('timeout', () => {
      socket.destroy();
      finish(null);
    });
  });
}

async function inspectHttpSafe(startUrl: string): Promise<{
  http: UrlModuleData['httpInspection'];
  finalUrl: string | null;
  latencyMs: number;
}> {
  const start = Date.now();
  const redirectChain: string[] = [startUrl];
  let currentUrl = startUrl;

  for (let hop = 0; hop <= 5; hop++) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        latencyMs: Date.now() - start,
        finalUrl: currentUrl,
        http: {
          reachable: false,
          statusCode: null,
          redirectCount: redirectChain.length - 1,
          redirectChain,
          serverHeader: null,
          contentType: null,
          contentSha256: null,
          pageTitle: null,
          metaDescription: null,
          bytesInspected: null,
          securityHeaders: {
            strictTransportSecurity: false,
            contentSecurityPolicy: false,
            xFrameOptions: false,
            xContentTypeOptions: false,
          },
          error: `Blocked unsupported redirect protocol: ${parsed.protocol}`,
        },
      };
    }

    const hostSafety = await resolveAndVerifyPublicHost(parsed.hostname);
    if (!hostSafety.safe) {
      return {
        latencyMs: Date.now() - start,
        finalUrl: currentUrl,
        http: {
          reachable: false,
          statusCode: null,
          redirectCount: redirectChain.length - 1,
          redirectChain,
          serverHeader: null,
          contentType: null,
          contentSha256: null,
          pageTitle: null,
          metaDescription: null,
          bytesInspected: null,
          securityHeaders: {
            strictTransportSecurity: false,
            contentSecurityPolicy: false,
            xFrameOptions: false,
            xContentTypeOptions: false,
          },
          error: hostSafety.reason || 'Destination blocked by SSRF policy.',
        },
      };
    }

    try {
      const response = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(6500),
        headers: {
          'User-Agent': 'OSINTX-URL-Inspector/1.0',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel().catch(() => {});
        const location = response.headers.get('location');
        if (location && hop < 5) {
          const nextUrl = new URL(location, currentUrl).toString();
          redirectChain.push(nextUrl);
          currentUrl = nextUrl;
          continue;
        }
      }

      const contentType = response.headers.get('content-type');
      const fp = await readBoundedBodyFingerprint(response, contentType);

      return {
        latencyMs: Date.now() - start,
        finalUrl: currentUrl,
        http: {
          reachable: true,
          statusCode: response.status,
          redirectCount: redirectChain.length - 1,
          redirectChain,
          serverHeader: response.headers.get('server'),
          contentType,
          contentSha256: fp.sha256,
          pageTitle: fp.pageTitle,
          metaDescription: fp.metaDescription,
          bytesInspected: fp.bytes,
          securityHeaders: {
            strictTransportSecurity: response.headers.has('strict-transport-security'),
            contentSecurityPolicy: response.headers.has('content-security-policy'),
            xFrameOptions: response.headers.has('x-frame-options'),
            xContentTypeOptions: response.headers.has('x-content-type-options'),
          },
          error: null,
        },
      };
    } catch (err) {
      return {
        latencyMs: Date.now() - start,
        finalUrl: currentUrl,
        http: {
          reachable: false,
          statusCode: null,
          redirectCount: redirectChain.length - 1,
          redirectChain,
          serverHeader: null,
          contentType: null,
          contentSha256: null,
          pageTitle: null,
          metaDescription: null,
          bytesInspected: null,
          securityHeaders: {
            strictTransportSecurity: false,
            contentSecurityPolicy: false,
            xFrameOptions: false,
            xContentTypeOptions: false,
          },
          error: err instanceof Error ? err.message : 'HTTP inspection failed.',
        },
      };
    }
  }

  return {
    latencyMs: Date.now() - start,
    finalUrl: currentUrl,
    http: {
      reachable: false,
      statusCode: null,
      redirectCount: redirectChain.length - 1,
      redirectChain,
      serverHeader: null,
      contentType: null,
      contentSha256: null,
      pageTitle: null,
      metaDescription: null,
      bytesInspected: null,
      securityHeaders: {
        strictTransportSecurity: false,
        contentSecurityPolicy: false,
        xFrameOptions: false,
        xContentTypeOptions: false,
      },
      error: 'Exceeded maximum redirect hops (5).',
    },
  };
}

export async function analyzeUrl(submittedUrl: string): Promise<{
  data: UrlModuleData;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}> {
  const parsed = new URL(submittedUrl);
  const hostname = parsed.hostname.toLowerCase();
  const sources: SourceReference[] = [];
  const timeline: TimelineEntry[] = [];

  const lexicalSignals: UrlModuleData['lexicalSignals'] = {
    usesIpLiteral: net.isIP(hostname) !== 0,
    usesPunycode: hostname.includes('xn--'),
    hasAtSymbol: submittedUrl.includes('@'),
    isShortener: SHORTENER_DOMAINS.has(hostname),
    subdomainDepth: Math.max(0, hostname.split('.').length - 2),
    urlLength: submittedUrl.length,
    suspiciousPort: Boolean(parsed.port && parsed.port !== '80' && parsed.port !== '443'),
  };

  timeline.push({
    step: 'Lexical & Structural URL Analysis',
    status: 'completed',
    detail: `Parsed ${parsed.protocol}//${hostname} (depth=${lexicalSignals.subdomainDepth}, length=${lexicalSignals.urlLength}).`,
    timestamp: new Date().toISOString(),
  });

  // 1. Safe SSRF-guarded HTTP inspection & TLS verification
  const [httpResult, hostSslValid] = await Promise.all([
    inspectHttpSafe(submittedUrl),
    parsed.protocol === 'https:' ? checkHostTlsValid(hostname) : Promise.resolve(null),
  ]);

  recordSourceExecution(
    'http_inspector',
    httpResult.http.reachable,
    httpResult.latencyMs,
    httpResult.http.reachable ? null : httpResult.http.error
  );

  sources.push({
    name: 'SSRF-Guarded HTTP Header & Hash Inspector',
    category: 'HTTP & Transport',
    status: httpResult.http.reachable ? 'live' : 'unavailable',
    latencyMs: httpResult.latencyMs,
    note: httpResult.http.reachable
      ? `HTTP ${httpResult.http.statusCode} · ${httpResult.http.redirectCount} redirect(s) · SHA-256 ${
          httpResult.http.contentSha256 ? httpResult.http.contentSha256.slice(0, 12) : 'n/a'
        }`
      : httpResult.http.error || 'Target URL unreachable.',
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'Safe Redirect & Header Trace',
    status: httpResult.http.reachable ? 'completed' : 'warning',
    detail: httpResult.http.reachable
      ? `Followed ${httpResult.http.redirectCount} hop(s) to ${httpResult.finalUrl}.`
      : httpResult.http.error || 'HTTP connection failed.',
    timestamp: new Date().toISOString(),
  });

  // 2. OpenPhish Live Community Phishing Feed Check
  const phishCheck = await checkOpenPhishFeed(submittedUrl, hostname);
  recordSourceExecution(
    'openphish_feed',
    phishCheck.status !== 'unavailable',
    phishCheck.latencyMs,
    phishCheck.status === 'unavailable' ? 'OpenPhish feed unavailable' : null
  );

  const threatIntel: UrlModuleData['threatIntel'] = {
    urlhausStatus: phishCheck.status,
    urlhausThreat: phishCheck.matchType,
    urlhausTags: phishCheck.status === 'listed' ? ['phishing', 'openphish'] : [],
    urlhausReference: phishCheck.status === 'listed' ? 'https://openphish.com/feed.txt' : null,
    virusTotalAvailable: false,
    vtMalicious: null,
    vtSuspicious: null,
  };

  sources.push({
    name: 'OpenPhish Community Phishing Feed',
    category: 'Phishing & Malware Intelligence',
    status: phishCheck.status === 'unavailable' ? 'unavailable' : 'live',
    url: 'https://openphish.com/feed.txt',
    latencyMs: phishCheck.latencyMs,
    note:
      phishCheck.status === 'listed'
        ? `LISTED in OpenPhish (${phishCheck.matchType})`
        : phishCheck.status === 'clean'
        ? `Checked against ${phishCheck.feedSize} active OpenPhish URLs — not listed.`
        : 'OpenPhish community feed unavailable.',
    timestamp: new Date().toISOString(),
  });

  // 3. Optional VirusTotal URL Enrichment
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    const urlId = Buffer.from(submittedUrl).toString('base64url');
    const vtRes = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': vtKey },
    });
    if (vtRes.ok) {
      try {
        const vtJson = JSON.parse(vtRes.text) as {
          data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
        };
        const stats = vtJson.data?.attributes?.last_analysis_stats;
        if (stats) {
          threatIntel.virusTotalAvailable = true;
          threatIntel.vtMalicious = stats.malicious ?? 0;
          threatIntel.vtSuspicious = stats.suspicious ?? 0;
        }
      } catch {
        // unavailable
      }
    }
    recordSourceExecution(
      'virustotal_api',
      threatIntel.virusTotalAvailable,
      vtRes.latencyMs,
      threatIntel.virusTotalAvailable ? null : `HTTP ${vtRes.status || 'timeout'}`
    );
    sources.push({
      name: 'VirusTotal URL API v3',
      category: 'Multi-Engine Reputation',
      status: threatIntel.virusTotalAvailable ? 'live' : 'unavailable',
      latencyMs: vtRes.latencyMs,
      note: threatIntel.virusTotalAvailable
        ? `Detections: ${threatIntel.vtMalicious} malicious, ${threatIntel.vtSuspicious} suspicious.`
        : `No cached VirusTotal report or lookup failed (HTTP ${vtRes.status || 'timeout'}).`,
      timestamp: new Date().toISOString(),
    });
  } else {
    sources.push({
      name: 'VirusTotal URL API v3',
      category: 'Multi-Engine Reputation',
      status: 'skipped',
      note: 'Optional VIRUSTOTAL_API_KEY not configured on server; skipped.',
      timestamp: new Date().toISOString(),
    });
  }

  return {
    data: {
      submittedUrl,
      finalUrl: httpResult.finalUrl,
      protocol: parsed.protocol.replace(':', ''),
      hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
      path: `${parsed.pathname}${parsed.search}`,
      lexicalSignals,
      httpInspection: httpResult.http,
      threatIntel,
      hostSslValid,
      waybackLookupUrl: `https://web.archive.org/web/*/${submittedUrl}`,
    },
    sources,
    timeline,
  };
}


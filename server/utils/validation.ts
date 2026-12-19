import dns from 'node:dns/promises';
import net from 'node:net';
import { z } from 'zod';

export const DomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3, 'Domain must be at least 3 characters.')
  .max(253, 'Domain exceeds maximum length.')
  .transform((val) => val.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.+$/, ''))
  .refine(
    (val) => /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(val),
    'Enter a valid public domain name (e.g. example.com).'
  );

export const IpSchema = z
  .string()
  .trim()
  .refine((val) => net.isIP(val) !== 0, 'Enter a valid IPv4 or IPv6 address.');

export const UrlSchema = z
  .string()
  .trim()
  .min(4, 'URL is too short.')
  .max(1024, 'URL exceeds maximum length.')
  .transform((val) => (/^https?:\/\//i.test(val) ? val : `https://${val}`))
  .refine((val) => {
    try {
      const parsed = new URL(val);
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname);
    } catch {
      return false;
    }
  }, 'Enter a valid HTTP or HTTPS URL.');

export const EmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(5, 'Email address is too short.')
  .max(254, 'Email address exceeds maximum RFC length.')
  .email('Enter a valid email address.');

export const UsernameSchema = z
  .string()
  .trim()
  .transform((val) => val.replace(/^@+/, ''))
  .refine((val) => val.length >= 2, 'Username must be at least 2 characters.')
  .refine((val) => val.length <= 39, 'Username must be 39 characters or fewer.')
  .refine(
    (val) => /^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,37}[a-zA-Z0-9])?$/.test(val),
    'Username may contain letters, numbers, dots, underscores, and hyphens only.'
  );

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

export function classifyIpAddress(ip: string): { isPrivateOrReserved: boolean; reason: string } {
  const normalized = ip.trim().toLowerCase();

  // Strip IPv4-mapped IPv6 prefix ::ffff:
  if (normalized.startsWith('::ffff:')) {
    const embedded = normalized.slice(7);
    if (net.isIPv4(embedded)) {
      return classifyIpAddress(embedded);
    }
  }

  if (net.isIPv4(normalized)) {
    const intVal = ipv4ToInt(normalized);
    if (intVal === null) return { isPrivateOrReserved: true, reason: 'Invalid IPv4 octets' };

    const ranges: Array<[number, number, string]> = [
      [0x00000000, 0x00ffffff, 'RFC 1122 Current Network (0.0.0.0/8)'],
      [0x0a000000, 0x0affffff, 'RFC 1918 Private Network (10.0.0.0/8)'],
      [0x64400000, 0x647fffff, 'RFC 6598 Shared Carrier-Grade NAT (100.64.0.0/10)'],
      [0x7f000000, 0x7fffffff, 'RFC 1122 Loopback Range (127.0.0.0/8)'],
      [0xa9fe0000, 0xa9feffff, 'RFC 3927 Link-Local / Cloud Metadata (169.254.0.0/16)'],
      [0xac100000, 0xac1fffff, 'RFC 1918 Private Network (172.16.0.0/12)'],
      [0xc0000000, 0xc00000ff, 'RFC 6890 IETF Protocol Assignments (192.0.0.0/24)'],
      [0xc0000200, 0xc00002ff, 'RFC 5737 Documentation TEST-NET-1 (192.0.2.0/24)'],
      [0xc0a80000, 0xc0a8ffff, 'RFC 1918 Private Network (192.168.0.0/16)'],
      [0xc6120000, 0xc613ffff, 'RFC 2544 Benchmarking (198.18.0.0/15)'],
      [0xc6336400, 0xc63364ff, 'RFC 5737 Documentation TEST-NET-2 (198.51.100.0/24)'],
      [0xcb007100, 0xcb0071ff, 'RFC 5737 Documentation TEST-NET-3 (203.0.113.0/24)'],
      [0xe0000000, 0xefffffff, 'RFC 5771 Multicast (224.0.0.0/4)'],
      [0xf0000000, 0xffffffff, 'RFC 1112 Reserved / Broadcast (240.0.0.0/4)'],
    ];

    for (const [start, end, label] of ranges) {
      if (intVal >= start && intVal <= end) {
        return { isPrivateOrReserved: true, reason: label };
      }
    }
    return { isPrivateOrReserved: false, reason: 'Publicly routable IPv4 address' };
  }

  if (net.isIPv6(normalized)) {
    if (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('fe80:') ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('ff') ||
      normalized.startsWith('2001:db8:')
    ) {
      return { isPrivateOrReserved: true, reason: 'Non-public, loopback, link-local, or reserved IPv6 range' };
    }
    return { isPrivateOrReserved: false, reason: 'Publicly routable IPv6 address' };
  }

  return { isPrivateOrReserved: true, reason: 'Unrecognized IP format' };
}

export async function resolveAndVerifyPublicHost(hostname: string): Promise<{ safe: boolean; ips: string[]; reason?: string }> {
  const lower = hostname.trim().toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.lan')
  ) {
    return { safe: false, ips: [], reason: 'Internal or loopback hostnames are blocked by security policy.' };
  }

  if (net.isIP(lower) !== 0) {
    const check = classifyIpAddress(lower);
    return {
      safe: !check.isPrivateOrReserved,
      ips: [lower],
      reason: check.isPrivateOrReserved ? `Blocked non-public IP: ${check.reason}` : undefined,
    };
  }

  try {
    const records = await dns.lookup(lower, { all: true });
    if (!records || records.length === 0) {
      return { safe: false, ips: [], reason: 'Hostname did not resolve to any IP address.' };
    }
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      const check = classifyIpAddress(ip);
      if (check.isPrivateOrReserved) {
        return {
          safe: false,
          ips,
          reason: `Hostname resolved to restricted IP range (${check.reason}).`,
        };
      }
    }
    return { safe: true, ips };
  } catch {
    return { safe: false, ips: [], reason: 'DNS resolution failed or host does not exist.' };
  }
}

export async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 7000
): Promise<{ ok: boolean; status: number; headers: Headers; text: string; latencyMs: number; error?: string }> {
  const start = Date.now();
  try {
    const response = await fetch(url, {
      ...options,
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'User-Agent': 'OSINTX-Security-Analyzer/1.0 (+public-osint-lookup)',
        Accept: 'application/json, text/plain, */*',
        ...(options.headers || {}),
      },
    });
    const text = await response.text();
    return {
      ok: response.ok,
      status: response.status,
      headers: response.headers,
      text,
      latencyMs: Date.now() - start,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      headers: new Headers(),
      text: '',
      latencyMs: Date.now() - start,
      error: err instanceof Error ? err.message : 'Network request timed out',
    };
  }
}

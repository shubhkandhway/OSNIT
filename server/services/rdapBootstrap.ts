import net from 'node:net';
import { fetchWithTimeout } from '../utils/validation.ts';

interface IanaBootstrap {
  services: Array<[string[], string[]]>;
}

let dnsBootstrapCache: { data: IanaBootstrap; fetchedAt: number } | null = null;
let ipv4BootstrapCache: { data: IanaBootstrap; fetchedAt: number } | null = null;

const CACHE_TTL_MS = 6 * 60 * 60 * 1000;

export async function resolveDomainRdapBaseUrl(domain: string): Promise<string | null> {
  const parts = domain.toLowerCase().split('.');
  const tld = parts[parts.length - 1];
  if (!tld) return null;

  if (!dnsBootstrapCache || Date.now() - dnsBootstrapCache.fetchedAt > CACHE_TTL_MS) {
    const res = await fetchWithTimeout('https://data.iana.org/rdap/dns.json', {}, 6000);
    if (res.ok) {
      try {
        dnsBootstrapCache = {
          data: JSON.parse(res.text) as IanaBootstrap,
          fetchedAt: Date.now(),
        };
      } catch {
        // ignore
      }
    }
  }

  if (dnsBootstrapCache) {
    for (const [tlds, urls] of dnsBootstrapCache.data.services) {
      if (tlds.map((t) => t.toLowerCase()).includes(tld) && urls.length > 0) {
        return urls[0].replace(/\/+$/, '');
      }
    }
  }

  return null;
}

export async function resolveIpRdapBaseUrl(ip: string): Promise<string> {
  if (net.isIPv4(ip)) {
    const firstOctet = Number(ip.split('.')[0]);
    if (!ipv4BootstrapCache || Date.now() - ipv4BootstrapCache.fetchedAt > CACHE_TTL_MS) {
      const res = await fetchWithTimeout('https://data.iana.org/rdap/ipv4.json', {}, 6000);
      if (res.ok) {
        try {
          ipv4BootstrapCache = {
            data: JSON.parse(res.text) as IanaBootstrap,
            fetchedAt: Date.now(),
          };
        } catch {
          // ignore
        }
      }
    }

    if (ipv4BootstrapCache && !Number.isNaN(firstOctet)) {
      const prefix = `${firstOctet}.0.0.0/8`;
      for (const [cidrs, urls] of ipv4BootstrapCache.data.services) {
        if (cidrs.includes(prefix) && urls.length > 0) {
          return urls[0].replace(/\/+$/, '');
        }
      }
    }
  }

  // Fallback to ARIN RDAP which redirects or serves regional lookups
  return 'https://rdap.arin.net/registry';
}

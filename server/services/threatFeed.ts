import { fetchWithTimeout } from '../utils/validation.ts';

let openPhishCache: { urls: Set<string>; hosts: Set<string>; fetchedAt: number } | null = null;
const PHISH_CACHE_TTL_MS = 15 * 60 * 1000;

export async function checkOpenPhishFeed(
  targetUrl: string,
  hostname: string
): Promise<{
  status: 'listed' | 'clean' | 'unavailable';
  latencyMs: number;
  matchType: string | null;
  feedSize: number;
}> {
  const start = Date.now();
  if (!openPhishCache || Date.now() - openPhishCache.fetchedAt > PHISH_CACHE_TTL_MS) {
    const feedRes = await fetchWithTimeout('https://openphish.com/feed.txt', {}, 7000);
    if (feedRes.ok && feedRes.text.trim().length > 0) {
      const urls = new Set<string>();
      const hosts = new Set<string>();
      for (const rawLine of feedRes.text.split('\n')) {
        const line = rawLine.trim();
        if (!line) continue;
        urls.add(line);
        try {
          hosts.add(new URL(line).hostname.toLowerCase());
        } catch {
          // ignore malformed feed lines
        }
      }
      openPhishCache = { urls, hosts, fetchedAt: Date.now() };
    }
  }

  if (!openPhishCache) {
    return { status: 'unavailable', latencyMs: Date.now() - start, matchType: null, feedSize: 0 };
  }

  const normalizedUrl = targetUrl.replace(/\/+$/, '');
  const lowerHost = hostname.toLowerCase();
  if (openPhishCache.urls.has(targetUrl) || openPhishCache.urls.has(normalizedUrl)) {
    return {
      status: 'listed',
      latencyMs: Date.now() - start,
      matchType: 'Exact Phishing URL Match',
      feedSize: openPhishCache.urls.size,
    };
  }
  if (openPhishCache.hosts.has(lowerHost)) {
    return {
      status: 'listed',
      latencyMs: Date.now() - start,
      matchType: 'Host Listed in OpenPhish Active Feed',
      feedSize: openPhishCache.urls.size,
    };
  }

  return {
    status: 'clean',
    latencyMs: Date.now() - start,
    matchType: null,
    feedSize: openPhishCache.urls.size,
  };
}

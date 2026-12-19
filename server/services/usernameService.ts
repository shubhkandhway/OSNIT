import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import type {
  PublicProfileData,
  SourceReference,
  TimelineEntry,
  UsernameModuleData,
  UsernamePlatformResult,
  UsernamePlatformStatus,
  UsernameSearchScope,
} from '../../src/types/osint.ts';
import { fetchWithTimeout } from '../utils/validation.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const PYTHON_VENV_BIN = path.join(PROJECT_ROOT, '.venv', 'bin', 'python');
const PYTHON_BIN = fs.existsSync(PYTHON_VENV_BIN) ? PYTHON_VENV_BIN : 'python3';
const RUNNER_PATH = path.join(PROJECT_ROOT, 'server', 'python', 'username_runner.py');

const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

// In-memory LRU TTL cache (5 minutes, max 40 searches)
const CACHE_TTL_MS = 5 * 60_000;
const MAX_CACHE_ENTRIES = 40;
const searchCache = new Map<
  string,
  {
    expiresAt: number;
    result: {
      data: UsernameModuleData;
      sources: SourceReference[];
      timeline: TimelineEntry[];
    };
  }
>();

// Concurrency gate for Python Maigret/Sherlock subprocesses
const MAX_CONCURRENT_PYTHON = 3;
let activePythonJobs = 0;

// Authoritative API / specialized verifier platforms where Node logic enforces strict anti-false-positive checks
const OFFICIAL_API_PLATFORMS = new Set([
  'github',
  'gitlab',
  'codeberg',
  'hackernews',
  'devto',
  'keybase',
  'npm',
  'pypi',
  'tiktok',
  'reddit',
  'telegram',
]);

// Platforms where Sherlock signature checks are known to false-positive on WAF/generic 200 shells
const SHERLOCK_FP_EXCLUSIONS = new Set(['reddit', 'tiktok', 'wikipedia', 'x', 'instagram', 'facebook']);

// Core pinned ordering priority for display
const PRIORITY_PLATFORM_ORDER = [
  'github',
  'instagram',
  'x',
  'youtube',
  'tiktok',
  'reddit',
  'pinterest',
  'telegram',
  'facebook',
  'gitlab',
  'codeberg',
  'keybase',
  'devto',
  'hackernews',
  'npm',
  'pypi',
  'medium',
  'bluesky',
  'soundcloud',
  'twitch',
  'dockerhub',
  'patreon',
];

export interface UsernameProgressEvent {
  type: 'init' | 'platform_start' | 'platform_result' | 'engine_status';
  totalPlatforms: number;
  platformId?: string;
  platform?: string;
  engine?: string;
  message?: string;
  result?: UsernamePlatformResult;
}

export interface AnalyzeUsernameOptions {
  scope?: UsernameSearchScope;
  refresh?: boolean;
  signal?: AbortSignal;
}

interface PythonRunnerEvent {
  event: string;
  username?: string;
  mode?: string;
  total_maigret?: number;
  maigret_version?: string;
  sherlock_available?: boolean;
  sherlock_version?: string | null;
  sites?: Array<{ platform: string; platform_id: string; category: string }>;
  platform?: string;
  platform_id?: string;
  category?: string;
  profile_url?: string;
  status?: UsernamePlatformStatus;
  http_status?: number | null;
  verification_method?: string;
  provider?: 'maigret' | 'sherlock';
  is_similar?: boolean;
  check_type?: string;
  public_profile_data?: PublicProfileData;
  evidence?: string;
  checked_at?: string;
  latency_ms?: number;
  error_message?: string | null;
  duration_ms?: number;
  message?: string;
  error?: string;
}

function isSafeHttpUrl(url: string | null | undefined): url is string {
  if (!url || typeof url !== 'string') return false;
  try {
    const parsed = new URL(url.trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function extractUrlsFromText(text: string | null | undefined): string[] {
  if (!text) return [];
  const matches = text.match(/https?:\/\/[^\s"'<>()]+/gi) || [];
  const cleaned = matches
    .map((u) => u.replace(/[.,;!?)]+$/, ''))
    .filter((u) => isSafeHttpUrl(u));
  return [...new Set(cleaned)].slice(0, 6);
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .trim();
}

function extractTitle(html: string): string {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return m ? decodeHtmlEntities(m[1]) : '';
}

function extractMetaContent(html: string, propertyName: string): string | null {
  const escaped = propertyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(`<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']*)["']`, 'i');
  const re2 = new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]+(?:property|name)=["']${escaped}["']`, 'i');
  const match = re1.exec(html) || re2.exec(html);
  return match && match[1] ? decodeHtmlEntities(match[1]) : null;
}

function buildPublicProfileData(params: {
  username: string;
  profileUrl: string;
  displayName?: string | null;
  bio?: string | null;
  avatarUrl?: string | null;
  websiteLinks?: string[];
  location?: string | null;
  createdAt?: string | null;
  metadata?: Array<{ label: string; value: string }>;
}): PublicProfileData {
  const displayName = params.displayName?.trim() || null;
  const bio = params.bio?.trim() || null;
  const avatarUrl = isSafeHttpUrl(params.avatarUrl) ? params.avatarUrl.trim() : null;
  const websiteLinks = (params.websiteLinks || []).filter((u) => isSafeHttpUrl(u)).slice(0, 6);
  const location = params.location?.trim() || null;
  const createdAt = params.createdAt?.trim() || null;
  const metadata = (params.metadata || []).slice(0, 8);

  const unavailable: string[] = [];
  if (!displayName) unavailable.push('display_name');
  if (!bio) unavailable.push('bio');
  if (!avatarUrl) unavailable.push('avatar_url');
  if (websiteLinks.length === 0) unavailable.push('website_links');
  if (!location) unavailable.push('location');
  if (!createdAt) unavailable.push('created_at');

  return {
    display_name: displayName,
    username: params.username,
    profile_url: params.profileUrl,
    bio,
    avatar_url: avatarUrl,
    website_links: websiteLinks,
    location,
    created_at: createdAt,
    metadata,
    unavailable_fields: unavailable,
  };
}

function finalizePlatformResult(
  base: Omit<
    UsernamePlatformResult,
    'username' | 'profile_url' | 'verification_method' | 'provider' | 'public_profile_data' | 'checked_at' | 'error_message'
  > & {
    verification_method?: string;
    provider?: 'maigret' | 'sherlock' | 'official_api' | 'hybrid';
    avatarUrl?: string | null;
    location?: string | null;
    metadata?: Array<{ label: string; value: string }>;
    public_profile_data?: PublicProfileData;
    error_message?: string | null;
  }
): UsernamePlatformResult {
  const safeProfileUrl = isSafeHttpUrl(base.profileUrl) ? base.profileUrl : '';
  const safeAvatar = isSafeHttpUrl(base.avatarUrl) ? base.avatarUrl : base.public_profile_data?.avatar_url || null;
  const publicData =
    base.public_profile_data ||
    buildPublicProfileData({
      username: base.searchedUsername,
      profileUrl: safeProfileUrl,
      displayName: base.displayName,
      bio: base.bio,
      avatarUrl: safeAvatar,
      websiteLinks: base.extractedLinks,
      location: base.location,
      createdAt: base.createdAt,
      metadata: base.metadata,
    });

  const errorMessage =
    base.error_message !== undefined
      ? base.error_message
      : base.status === 'error' || base.status === 'restricted'
      ? base.evidence
      : null;

  const verificationMethod =
    base.verification_method ||
    (base.method === 'official_api'
      ? 'Official Platform REST API'
      : base.method === 'oembed'
      ? 'Official oEmbed Endpoint'
      : base.method === 'public_embed'
      ? 'Public Profile Embed Metadata'
      : 'Public Profile HTML & Redirect Verification');

  return {
    ...base,
    profileUrl: safeProfileUrl,
    username: base.searchedUsername,
    profile_url: safeProfileUrl,
    verification_method: verificationMethod,
    provider: base.provider || 'official_api',
    avatarUrl: safeAvatar,
    public_profile_data: publicData,
    checked_at: base.checkedAt,
    error_message: errorMessage,
  };
}

async function runProviderWithRetry(
  fn: (attempt: number) => Promise<UsernamePlatformResult>
): Promise<UsernamePlatformResult> {
  const started = Date.now();
  const first = await fn(1);
  const shouldRetry =
    first.status === 'error' ||
    ((first.status === 'unverified' || first.status === 'restricted') &&
      (first.httpStatus === 0 || first.httpStatus === 429 || (first.httpStatus !== null && first.httpStatus >= 500)));

  if (!shouldRetry) {
    return first;
  }

  await new Promise((r) => setTimeout(r, 350));
  const second = await fn(2);
  return {
    ...second,
    attempts: 2,
    latencyMs: Date.now() - started,
  };
}

// 1. GitHub (Official Public REST API)
async function checkGitHub(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://github.com/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://api.github.com/users/${encodeURIComponent(username)}`,
    { headers: { Accept: 'application/vnd.github+json' } },
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as Record<string, unknown>;
      const bio = typeof json.bio === 'string' && json.bio ? json.bio : null;
      const blog = typeof json.blog === 'string' && json.blog ? json.blog : null;
      const normalizedBlog = blog && !/^https?:\/\//i.test(blog) && blog.includes('.') ? `https://${blog}` : blog;
      const links = extractUrlsFromText([bio, normalizedBlog].filter(Boolean).join(' '));
      const avatarUrl = typeof json.avatar_url === 'string' && isSafeHttpUrl(json.avatar_url) ? json.avatar_url : null;
      const location = typeof json.location === 'string' && json.location ? json.location : null;
      const company = typeof json.company === 'string' && json.company ? json.company : null;
      const createdAt = typeof json.created_at === 'string' ? json.created_at : null;
      const metadata: Array<{ label: string; value: string }> = [
        { label: 'User ID', value: String(json.id ?? '') },
        { label: 'Public Repos', value: String(json.public_repos ?? 0) },
        { label: 'Followers', value: String(json.followers ?? 0) },
        { label: 'Following', value: String(json.following ?? 0) },
      ];
      if (company) metadata.push({ label: 'Organization', value: company });

      return finalizePlatformResult({
        platformId: 'github',
        platform: 'GitHub',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl: typeof json.html_url === 'string' ? json.html_url : profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'GitHub Users REST API v3',
        provider: 'official_api',
        displayName: typeof json.name === 'string' && json.name ? json.name : String(json.login || username),
        bio,
        avatarUrl,
        location,
        metadata,
        extractedLinks: links,
        publicMetrics: `${json.public_repos ?? 0} repos · ${json.followers ?? 0} followers`,
        createdAt,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `GitHub API returned login "${json.login}" (ID ${json.id}).`,
        note: 'Verified via GitHub public Users REST API.',
      });
    } catch {
      // fall through
    }
  }
  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'github',
      platform: 'GitHub',
      category: 'Code & Developer',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'official_api',
      verification_method: 'GitHub Users REST API v3',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'GitHub Users API returned HTTP 404 Not Found.',
      note: 'Username does not exist on GitHub.',
    });
  }
  const isRestricted = res.status === 403 || res.status === 429;
  return finalizePlatformResult({
    platformId: 'github',
    platform: 'GitHub',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: isRestricted ? 'restricted' : 'error',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'GitHub Users REST API v3',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `GitHub API returned HTTP ${res.status}.`,
    note: isRestricted ? 'GitHub unauthenticated API rate limit reached.' : 'GitHub API request failed.',
  });
}

// 2. Instagram (Public Embed Endpoint Verification)
async function checkInstagram(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.instagram.com/${encodeURIComponent(username)}/`;
  const embedUrl = `https://www.instagram.com/${encodeURIComponent(username)}/embed/`;
  const res = await fetchWithTimeout(
    embedUrl,
    {
      headers: {
        'User-Agent': 'Mozilla/5.0',
        Accept: 'text/html,application/xhtml+xml',
      },
    },
    7000
  );

  if (res.status === 200 && res.text) {
    const lowerUser = username.toLowerCase();
    const hasExactUsername =
      res.text.toLowerCase().includes(`"username":"${lowerUser}"`) ||
      res.text.toLowerCase().includes(`\\"username\\":\\"${lowerUser}\\"`);
    const hasProfilePic = res.text.includes('profile_pic_url');

    if (hasExactUsername && hasProfilePic) {
      const fullNameMatch = /\\?"full_name\\?":\\?"([^"\\]+)\\?"/.exec(res.text);
      const verifiedMatch = /\\?"is_verified\\?":(true|false)/.exec(res.text);
      const followersMatch = /\\?"followers_count\\?":(\d+)/.exec(res.text);
      const avatarMatch = /\\?"profile_pic_url\\?":\\?"(https:[^"\\]+)\\?"/.exec(res.text);
      const displayName = fullNameMatch ? decodeHtmlEntities(fullNameMatch[1]) : username;
      const verifiedLabel = verifiedMatch?.[1] === 'true' ? 'Verified badge · ' : '';
      const followerLabel = followersMatch ? `${Number(followersMatch[1]).toLocaleString()} followers` : 'Public embed profile';
      const avatarUrl = avatarMatch ? avatarMatch[1].replace(/\\u0026/g, '&').replace(/\\\//g, '/') : null;

      return finalizePlatformResult({
        platformId: 'instagram',
        platform: 'Instagram',
        category: 'Social & Web Presence',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_embed',
        verification_method: 'Instagram Public Embed Payload',
        provider: 'official_api',
        displayName,
        bio: null,
        avatarUrl,
        metadata: [
          ...(verifiedMatch ? [{ label: 'Verified Flag', value: verifiedMatch[1] }] : []),
          ...(followersMatch ? [{ label: 'Followers', value: followersMatch[1] }] : []),
        ],
        extractedLinks: [],
        publicMetrics: `${verifiedLabel}${followerLabel}`,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `Instagram embed payload confirmed username "${username}" and profile_pic_url.`,
        note: 'Verified via Instagram public profile embed metadata.',
      });
    }

    return finalizePlatformResult({
      platformId: 'instagram',
      platform: 'Instagram',
      category: 'Social & Web Presence',
      searchedUsername: username,
      profileUrl,
      status: 'unverified',
      httpStatus: 200,
      method: 'public_embed',
      verification_method: 'Instagram Public Embed Payload',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'Embed returned generic shell without profile metadata (private, restricted, or unregistered).',
      note: 'Instagram gates unauthenticated lookups for private or absent handles.',
    });
  }

  const isRestricted = res.status === 401 || res.status === 403 || res.status === 429 || (res.status >= 300 && res.status < 400);
  return finalizePlatformResult({
    platformId: 'instagram',
    platform: 'Instagram',
    category: 'Social & Web Presence',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : isRestricted ? 'restricted' : 'unverified',
    httpStatus: res.status || null,
    method: 'public_embed',
    verification_method: 'Instagram Public Embed Payload',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Instagram returned HTTP ${res.status}.`,
    note: 'Instagram endpoint restricted or rate-limited.',
  });
}

// 3. X (Public Profile Title & 404 Verification)
async function checkX(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://x.com/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    profileUrl,
    {
      redirect: 'manual',
      headers: {
        'User-Agent': BROWSER_UA,
        'Accept-Language': 'en-US,en;q=0.9',
      },
    },
    7000
  );

  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'x',
      platform: 'X',
      category: 'Social & Web Presence',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'public_profile_html',
      verification_method: 'X Public Profile Title & Response Check',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'X returned HTTP 404 (Page not found / X).',
      note: 'Handle is not registered or was removed on X.',
    });
  }

  if (res.status === 200) {
    const title = extractTitle(res.text);
    const lowerTitle = title.toLowerCase();
    const handleToken = `(@${username.toLowerCase()})`;

    if (lowerTitle.includes(handleToken) && !lowerTitle.includes('page not found')) {
      const displayName = title.replace(/\s*\(@[^)]+\)\s*\/\s*X\s*$/i, '').trim() || username;
      const ogDesc = extractMetaContent(res.text, 'og:description');
      const ogImage = extractMetaContent(res.text, 'og:image');
      return finalizePlatformResult({
        platformId: 'x',
        platform: 'X',
        category: 'Social & Web Presence',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'X Public Profile Metadata',
        provider: 'official_api',
        displayName,
        bio: ogDesc,
        avatarUrl: ogImage,
        extractedLinks: extractUrlsFromText(ogDesc),
        publicMetrics: 'Public X profile resolved',
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `HTML <title> confirmed handle match: "${title}".`,
        note: 'Verified via X public profile metadata.',
      });
    }

    if (lowerTitle.includes('page not found') || res.text.includes("This account doesn’t exist")) {
      return finalizePlatformResult({
        platformId: 'x',
        platform: 'X',
        category: 'Social & Web Presence',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'X Public Profile Absence Marker',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `HTTP 200 returned absent-account page ("${title || 'Page not found'}").`,
        note: 'Confirmed absent despite HTTP 200 shell.',
      });
    }

    return finalizePlatformResult({
      platformId: 'x',
      platform: 'X',
      category: 'Social & Web Presence',
      searchedUsername: username,
      profileUrl,
      status: 'restricted',
      httpStatus: 200,
      method: 'public_profile_html',
      verification_method: 'X Public Profile Anti-Bot Detection',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: `Received generic HTTP 200 page title "${title || '(empty)'}" without handle confirmation.`,
      note: 'X anti-bot/login interstitial prevented verification.',
    });
  }

  return finalizePlatformResult({
    platformId: 'x',
    platform: 'X',
    category: 'Social & Web Presence',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'public_profile_html',
    verification_method: 'X Public Profile Verification',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `X returned HTTP ${res.status}.`,
    note: 'X blocked or redirected the unauthenticated request.',
  });
}

// 4. YouTube (Handle Page @username)
async function checkYouTube(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.youtube.com/@${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    profileUrl,
    {
      headers: {
        'User-Agent': BROWSER_UA,
        'Accept-Language': 'en-US,en;q=0.9',
      },
    },
    7000
  );

  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'youtube',
      platform: 'YouTube',
      category: 'Video, Audio & Streaming',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'public_profile_html',
      verification_method: 'YouTube @handle Page Check',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'YouTube returned HTTP 404 Not Found for @handle.',
      note: 'No YouTube channel registered under this handle.',
    });
  }

  if (res.status === 200) {
    const title = extractTitle(res.text);
    if (title && title.endsWith('- YouTube') && !title.startsWith('404')) {
      const channelName = title.replace(/\s*-\s*YouTube$/, '').trim();
      const ogDesc = extractMetaContent(res.text, 'og:description');
      const ogImage = extractMetaContent(res.text, 'og:image');
      const canonical = extractMetaContent(res.text, 'og:url') || profileUrl;
      return finalizePlatformResult({
        platformId: 'youtube',
        platform: 'YouTube',
        category: 'Video, Audio & Streaming',
        searchedUsername: username,
        profileUrl: canonical.startsWith('http') ? canonical : profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'YouTube @handle OpenGraph Metadata',
        provider: 'official_api',
        displayName: channelName || username,
        bio: ogDesc ? ogDesc.slice(0, 220) : null,
        avatarUrl: ogImage,
        extractedLinks: extractUrlsFromText(ogDesc),
        publicMetrics: 'Public YouTube @handle channel',
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `YouTube page <title> confirmed channel "${channelName}".`,
        note: 'Verified via YouTube public @handle page.',
      });
    }
    return finalizePlatformResult({
      platformId: 'youtube',
      platform: 'YouTube',
      category: 'Video, Audio & Streaming',
      searchedUsername: username,
      profileUrl,
      status: 'restricted',
      httpStatus: 200,
      method: 'public_profile_html',
      verification_method: 'YouTube @handle Interstitial Check',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: `Unexpected title "${title}" on HTTP 200 response.`,
      note: 'YouTube returned consent or interstitial page.',
    });
  }

  return finalizePlatformResult({
    platformId: 'youtube',
    platform: 'YouTube',
    category: 'Video, Audio & Streaming',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'public_profile_html',
    verification_method: 'YouTube @handle Page Check',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `YouTube returned HTTP ${res.status}.`,
    note: 'YouTube request failed or was rate-limited.',
  });
}

// 5. TikTok (Official Public oEmbed Endpoint)
async function checkTikTok(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.tiktok.com/@${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://www.tiktok.com/oembed?url=${encodeURIComponent(profileUrl)}`,
    { headers: { Accept: 'application/json' } },
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as Record<string, unknown>;
      if (typeof json.author_unique_id === 'string' || typeof json.title === 'string') {
        const displayName =
          typeof json.author_name === 'string' && json.author_name
            ? json.author_name
            : typeof json.title === 'string'
            ? json.title
            : username;
        const avatarUrl = typeof json.thumbnail_url === 'string' ? json.thumbnail_url : null;
        return finalizePlatformResult({
          platformId: 'tiktok',
          platform: 'TikTok',
          category: 'Video, Audio & Streaming',
          searchedUsername: username,
          profileUrl: typeof json.author_url === 'string' ? json.author_url : profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'oembed',
          verification_method: 'Official TikTok oEmbed API',
          provider: 'official_api',
          displayName,
          bio: null,
          avatarUrl,
          metadata: typeof json.author_unique_id === 'string' ? [{ label: 'Unique ID', value: json.author_unique_id }] : [],
          extractedLinks: [],
          publicMetrics:
            typeof json.author_unique_id === 'string' ? `@${json.author_unique_id} via oEmbed` : 'Verified TikTok creator',
          createdAt: null,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `TikTok oEmbed confirmed creator profile (${json.author_url || profileUrl}).`,
          note: 'Verified via official TikTok oEmbed API.',
        });
      }
    } catch {
      // fall through
    }
  }

  if (res.status === 400) {
    return finalizePlatformResult({
      platformId: 'tiktok',
      platform: 'TikTok',
      category: 'Video, Audio & Streaming',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 400,
      method: 'oembed',
      verification_method: 'Official TikTok oEmbed API',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'TikTok oEmbed returned HTTP 400 (no public creator profile found).',
      note: 'Username not found via TikTok oEmbed.',
    });
  }

  return finalizePlatformResult({
    platformId: 'tiktok',
    platform: 'TikTok',
    category: 'Video, Audio & Streaming',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'oembed',
    verification_method: 'Official TikTok oEmbed API',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `TikTok oEmbed returned HTTP ${res.status}.`,
    note: 'TikTok oEmbed endpoint unavailable or rate-limited.',
  });
}

// 6. Pinterest (Public Profile Title & JSON Marker Verification)
async function checkPinterest(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.pinterest.com/${encodeURIComponent(username)}/`;
  const res = await fetchWithTimeout(
    profileUrl,
    {
      headers: {
        'User-Agent': BROWSER_UA,
        'Accept-Language': 'en-US,en;q=0.9',
      },
    },
    7000
  );

  if (res.status === 200) {
    const title = extractTitle(res.text);
    const hasProfileTitle = title.includes('Profile | Pinterest');
    const hasFullName = res.text.includes('"full_name"');
    const isNotFoundPage = !title && res.text.includes('User not found');

    if (hasProfileTitle && hasFullName) {
      const displayName = title.replace(/\s*\([^)]+\)\s*-\s*Profile\s*\|\s*Pinterest\s*$/i, '').trim() || username;
      const ogDesc = extractMetaContent(res.text, 'og:description');
      const ogImage = extractMetaContent(res.text, 'og:image');
      return finalizePlatformResult({
        platformId: 'pinterest',
        platform: 'Pinterest',
        category: 'Visual & Design',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'Pinterest ProfilePage Metadata',
        provider: 'official_api',
        displayName,
        bio: ogDesc ? ogDesc.slice(0, 220) : null,
        avatarUrl: ogImage,
        extractedLinks: extractUrlsFromText(ogDesc),
        publicMetrics: 'Public Pinterest profile resolved',
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `Pinterest HTML confirmed "${title}" and embedded full_name metadata.`,
        note: 'Verified via Pinterest public profile metadata.',
      });
    }

    if (isNotFoundPage || (!hasProfileTitle && !hasFullName)) {
      return finalizePlatformResult({
        platformId: 'pinterest',
        platform: 'Pinterest',
        category: 'Visual & Design',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'Pinterest Absence Marker Verification',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'Pinterest returned HTTP 200 empty/User-not-found shell (false-positive filtered).',
        note: 'No matching Pinterest profile found.',
      });
    }
  }

  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'pinterest',
      platform: 'Pinterest',
      category: 'Visual & Design',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'public_profile_html',
      verification_method: 'Pinterest HTTP Status Verification',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'Pinterest returned HTTP 404.',
      note: 'No matching Pinterest profile found.',
    });
  }

  return finalizePlatformResult({
    platformId: 'pinterest',
    platform: 'Pinterest',
    category: 'Visual & Design',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'public_profile_html',
    verification_method: 'Pinterest Profile Verification',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Pinterest returned HTTP ${res.status}.`,
    note: 'Pinterest request blocked or timed out.',
  });
}

// 7. Telegram (t.me Public Preview Metadata Verification)
async function checkTelegram(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://t.me/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(profileUrl, { headers: { 'User-Agent': BROWSER_UA } }, 6500);

  if (res.status === 200) {
    const title = extractTitle(res.text);
    const ogTitle = extractMetaContent(res.text, 'og:title');
    const ogDesc = extractMetaContent(res.text, 'og:description');
    const ogImage = extractMetaContent(res.text, 'og:image');
    const hasProfileCard = res.text.includes('tgme_page_title');
    const isContactShell = /^Telegram:\s*(Contact|Launch)\s*@/i.test((ogTitle || title).trim());

    if (hasProfileCard && !isContactShell && (title.startsWith('Telegram: View @') || Boolean(ogTitle && ogTitle.trim().length > 0))) {
      const safeAvatar = ogImage && !ogImage.includes('telegram.org/img/t_logo') ? ogImage : null;
      return finalizePlatformResult({
        platformId: 'telegram',
        platform: 'Telegram',
        category: 'Messaging & Channels',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'Telegram t.me Profile Card & OpenGraph',
        provider: 'official_api',
        displayName: ogTitle || username,
        bio: ogDesc ? ogDesc.slice(0, 220) : null,
        avatarUrl: safeAvatar,
        extractedLinks: extractUrlsFromText(ogDesc),
        publicMetrics: title.startsWith('Telegram: View @') ? 'Public Telegram channel/entity' : 'Public Telegram profile',
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `Telegram page verified tgme_page_title card with og:title "${ogTitle || title}".`,
        note: 'Verified via t.me public profile card and OpenGraph metadata.',
      });
    }

    return finalizePlatformResult({
      platformId: 'telegram',
      platform: 'Telegram',
      category: 'Messaging & Channels',
      searchedUsername: username,
      profileUrl,
      status: 'unverified',
      httpStatus: 200,
      method: 'public_profile_html',
      verification_method: 'Telegram t.me Generic Shell Filter',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: `t.me returned generic "${ogTitle || title}" shell without tgme_page_title card (shown for both unregistered and private handles).`,
      note: 'Telegram does not publicly confirm private or unregistered handles on web preview.',
    });
  }

  return finalizePlatformResult({
    platformId: 'telegram',
    platform: 'Telegram',
    category: 'Messaging & Channels',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'public_profile_html',
    verification_method: 'Telegram t.me Preview Check',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `t.me returned HTTP ${res.status}.`,
    note: 'Telegram web preview unreachable.',
  });
}

// 8. Reddit (Optional OAuth App Token + Public Endpoint Fallback)
let redditOAuthCache: { token: string; expiresAt: number } | null = null;

async function getRedditOAuthToken(): Promise<string | null> {
  const clientId = process.env.REDDIT_CLIENT_ID?.trim();
  const clientSecret = process.env.REDDIT_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) return null;

  if (redditOAuthCache && Date.now() < redditOAuthCache.expiresAt - 30_000) {
    return redditOAuthCache.token;
  }

  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
  const res = await fetchWithTimeout(
    'https://www.reddit.com/api/v1/access_token',
    {
      method: 'POST',
      headers: {
        Authorization: `Basic ${basic}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'OSINTX-Analyzer/1.0',
      },
      body: 'grant_type=client_credentials',
    },
    5500
  );

  if (res.ok) {
    try {
      const json = JSON.parse(res.text) as { access_token?: string; expires_in?: number };
      if (json.access_token) {
        redditOAuthCache = {
          token: json.access_token,
          expiresAt: Date.now() + (json.expires_in ?? 3600) * 1000,
        };
        return json.access_token;
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function checkReddit(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.reddit.com/user/${encodeURIComponent(username)}`;

  const oauthToken = await getRedditOAuthToken();
  const targetUrl = oauthToken
    ? `https://oauth.reddit.com/user/${encodeURIComponent(username)}/about`
    : `https://www.reddit.com/user/${encodeURIComponent(username)}/about.json`;

  const res = await fetchWithTimeout(
    targetUrl,
    {
      headers: {
        'User-Agent': 'OSINTX-Analyzer/1.0 (public-osint-lookup)',
        Accept: 'application/json',
        ...(oauthToken ? { Authorization: `Bearer ${oauthToken}` } : {}),
      },
    },
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as { data?: Record<string, unknown> };
      if (json.data && typeof json.data.name === 'string') {
        const sub = json.data.subreddit as Record<string, unknown> | undefined;
        const bio = typeof sub?.public_description === 'string' && sub.public_description ? sub.public_description : null;
        const avatarRaw = typeof json.data.icon_img === 'string' ? json.data.icon_img.split('?')[0] : null;
        const createdUtc =
          typeof json.data.created_utc === 'number' ? new Date(json.data.created_utc * 1000).toISOString() : null;
        return finalizePlatformResult({
          platformId: 'reddit',
          platform: 'Reddit',
          category: 'Community & Publishing',
          searchedUsername: username,
          profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'official_api',
          verification_method: oauthToken ? 'Reddit Official OAuth API' : 'Reddit Public User JSON API',
          provider: 'official_api',
          displayName: String(json.data.name),
          bio,
          avatarUrl: avatarRaw,
          metadata: [{ label: 'Total Karma', value: String(json.data.total_karma ?? 0) }],
          extractedLinks: extractUrlsFromText(bio),
          publicMetrics: `${json.data.total_karma ?? 0} karma`,
          createdAt: createdUtc,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `Reddit API confirmed u/${json.data.name} (${json.data.total_karma ?? 0} karma).`,
          note: oauthToken ? 'Verified via Reddit OAuth API.' : 'Verified via Reddit public user JSON.',
        });
      }
    } catch {
      // fall through
    }
  }

  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'reddit',
      platform: 'Reddit',
      category: 'Community & Publishing',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'official_api',
      verification_method: oauthToken ? 'Reddit Official OAuth API' : 'Reddit Public User JSON API',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'Reddit returned HTTP 404 Not Found.',
      note: 'Username not registered on Reddit.',
    });
  }

  return finalizePlatformResult({
    platformId: 'reddit',
    platform: 'Reddit',
    category: 'Community & Publishing',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: oauthToken ? 'Reddit Official OAuth API' : 'Reddit Public User JSON API',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Reddit blocked unauthenticated datacenter request (HTTP ${res.status}).`,
    note: oauthToken
      ? `Reddit OAuth returned HTTP ${res.status}.`
      : 'Reddit WAF requires REDDIT_CLIENT_ID/SECRET for server-side verification.',
  });
}

// 9. Facebook (Redirect & Login-Gate Aware Verification)
async function checkFacebook(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.facebook.com/${encodeURIComponent(username)}`;

  try {
    const response = await fetch(profileUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(6500),
      headers: {
        'User-Agent': BROWSER_UA,
        'Accept-Language': 'en-US,en;q=0.9',
      },
    });
    const location = response.headers.get('location') || '';
    const text = response.status === 200 ? await response.text() : '';
    await response.body?.cancel().catch(() => {});

    if (response.status >= 300 && response.status < 400 && location.includes('/login')) {
      return finalizePlatformResult({
        platformId: 'facebook',
        platform: 'Facebook',
        category: 'Social & Web Presence',
        searchedUsername: username,
        profileUrl,
        status: 'restricted',
        httpStatus: response.status,
        method: 'public_profile_html',
        verification_method: 'Facebook Redirect & Login-Gate Inspection',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `HTTP ${response.status} redirected to Facebook login gate (${location.slice(0, 60)}).`,
        note: 'Facebook requires an authenticated session from server IPs; cannot verify publicly.',
      });
    }

    if (response.status === 404) {
      return finalizePlatformResult({
        platformId: 'facebook',
        platform: 'Facebook',
        category: 'Social & Web Presence',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 404,
        method: 'public_profile_html',
        verification_method: 'Facebook HTTP Status Check',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'Facebook returned HTTP 404.',
        note: 'Facebook profile or page not found.',
      });
    }

    if (response.status === 200) {
      const title = extractTitle(text);
      const isLoginShell =
        !title ||
        title.toLowerCase().includes('log in') ||
        title.toLowerCase().includes('log into facebook') ||
        title.toLowerCase() === 'facebook';

      if (!isLoginShell) {
        const ogDesc = extractMetaContent(text, 'og:description');
        const ogImage = extractMetaContent(text, 'og:image');
        return finalizePlatformResult({
          platformId: 'facebook',
          platform: 'Facebook',
          category: 'Social & Web Presence',
          searchedUsername: username,
          profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'public_profile_html',
          verification_method: 'Facebook Public Page Metadata',
          provider: 'official_api',
          displayName: title.replace(/\s*\|\s*Facebook\s*$/i, '').trim(),
          bio: ogDesc ? ogDesc.slice(0, 220) : null,
          avatarUrl: ogImage,
          extractedLinks: extractUrlsFromText(ogDesc),
          publicMetrics: 'Public Facebook page resolved',
          createdAt: null,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `Facebook returned public page title "${title}".`,
          note: 'Verified via Facebook public page title.',
        });
      }
    }

    return finalizePlatformResult({
      platformId: 'facebook',
      platform: 'Facebook',
      category: 'Social & Web Presence',
      searchedUsername: username,
      profileUrl,
      status: 'restricted',
      httpStatus: response.status,
      method: 'public_profile_html',
      verification_method: 'Facebook Login-Gate Inspection',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: `Facebook returned HTTP ${response.status} login/interstitial gate.`,
      note: 'Facebook restricts unauthenticated automated lookups.',
    });
  } catch (err) {
    return finalizePlatformResult({
      platformId: 'facebook',
      platform: 'Facebook',
      category: 'Social & Web Presence',
      searchedUsername: username,
      profileUrl,
      status: 'error',
      httpStatus: null,
      method: 'public_profile_html',
      verification_method: 'Facebook Public Page Check',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: err instanceof Error ? err.message : 'Facebook request failed.',
      note: 'Network timeout or connection error.',
    });
  }
}

// 10. GitLab (Official REST API v4)
async function checkGitLab(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://gitlab.com/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://gitlab.com/api/v4/users?username=${encodeURIComponent(username)}`,
    {},
    6500
  );

  if (res.status === 200) {
    try {
      const arr = JSON.parse(res.text) as Array<Record<string, unknown>>;
      if (Array.isArray(arr) && arr.length > 0) {
        const user = arr[0];
        const avatarUrl = typeof user.avatar_url === 'string' ? user.avatar_url : null;
        return finalizePlatformResult({
          platformId: 'gitlab',
          platform: 'GitLab',
          category: 'Code & Developer',
          searchedUsername: username,
          profileUrl: typeof user.web_url === 'string' ? user.web_url : profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'official_api',
          verification_method: 'GitLab Users REST API v4',
          provider: 'official_api',
          displayName: typeof user.name === 'string' ? user.name : username,
          bio: null,
          avatarUrl,
          metadata: [
            { label: 'User ID', value: String(user.id ?? '') },
            ...(typeof user.state === 'string' ? [{ label: 'State', value: user.state }] : []),
          ],
          extractedLinks: [],
          publicMetrics: typeof user.state === 'string' ? `State: ${user.state}` : null,
          createdAt: null,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `GitLab Users API v4 returned user ID ${user.id}.`,
          note: 'Verified via GitLab public Users API v4.',
        });
      }
      return finalizePlatformResult({
        platformId: 'gitlab',
        platform: 'GitLab',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'GitLab Users REST API v4',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'GitLab Users API v4 returned empty result array [].',
        note: 'No matching public GitLab account.',
      });
    } catch {
      // fall through
    }
  }
  return finalizePlatformResult({
    platformId: 'gitlab',
    platform: 'GitLab',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : res.status === 403 || res.status === 429 ? 'restricted' : 'unverified',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'GitLab Users REST API v4',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `GitLab API returned HTTP ${res.status}.`,
    note: 'GitLab API unavailable.',
  });
}

// 11. Codeberg (Official Forgejo REST API)
async function checkCodeberg(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://codeberg.org/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(`https://codeberg.org/api/v1/users/${encodeURIComponent(username)}`, {}, 6500);

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as Record<string, unknown>;
      const bio = typeof json.description === 'string' && json.description ? json.description : null;
      const website = typeof json.website === 'string' && json.website ? json.website : null;
      const avatarUrl = typeof json.avatar_url === 'string' ? json.avatar_url : null;
      const location = typeof json.location === 'string' && json.location ? json.location : null;
      return finalizePlatformResult({
        platformId: 'codeberg',
        platform: 'Codeberg',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'Codeberg Forgejo REST API v1',
        provider: 'official_api',
        displayName: typeof json.full_name === 'string' && json.full_name ? json.full_name : username,
        bio,
        avatarUrl,
        location,
        metadata: [
          { label: 'Followers', value: String(json.followers_count ?? 0) },
          { label: 'Following', value: String(json.following_count ?? 0) },
        ],
        extractedLinks: extractUrlsFromText([bio, website].filter(Boolean).join(' ')),
        publicMetrics: `${json.followers_count ?? 0} followers · ${json.following_count ?? 0} following`,
        createdAt: typeof json.created === 'string' ? json.created : null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `Codeberg API confirmed login "${json.login || username}".`,
        note: 'Verified via Codeberg Forgejo REST API.',
      });
    } catch {
      // fall through
    }
  }
  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'codeberg',
      platform: 'Codeberg',
      category: 'Code & Developer',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'official_api',
      verification_method: 'Codeberg Forgejo REST API v1',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'Codeberg API returned HTTP 404.',
      note: 'Username not registered on Codeberg.',
    });
  }
  return finalizePlatformResult({
    platformId: 'codeberg',
    platform: 'Codeberg',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'Codeberg Forgejo REST API v1',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Codeberg API returned HTTP ${res.status}.`,
    note: 'Codeberg API unavailable.',
  });
}

// 12. Hacker News (Official Firebase API)
async function checkHackerNews(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://news.ycombinator.com/user?id=${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(username)}.json`,
    {},
    6500
  );

  if (res.status === 200) {
    const trimmed = res.text.trim();
    if (trimmed === 'null' || !trimmed) {
      return finalizePlatformResult({
        platformId: 'hackernews',
        platform: 'Hacker News',
        category: 'Community & Publishing',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'Hacker News Official Firebase API',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'Hacker News Firebase API returned null.',
        note: 'No user registered on Hacker News.',
      });
    }
    try {
      const json = JSON.parse(trimmed) as Record<string, unknown>;
      const aboutRaw = typeof json.about === 'string' ? json.about : null;
      const bio = aboutRaw ? decodeHtmlEntities(aboutRaw.replace(/<[^>]*>/g, ' ')).slice(0, 220) : null;
      const createdAt = typeof json.created === 'number' ? new Date(json.created * 1000).toISOString() : null;
      return finalizePlatformResult({
        platformId: 'hackernews',
        platform: 'Hacker News',
        category: 'Community & Publishing',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'Hacker News Official Firebase API',
        provider: 'official_api',
        displayName: typeof json.id === 'string' ? json.id : username,
        bio,
        metadata: [{ label: 'Karma', value: String(json.karma ?? 0) }],
        extractedLinks: extractUrlsFromText(aboutRaw),
        publicMetrics: `${json.karma ?? 0} karma`,
        createdAt,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `Hacker News Firebase API confirmed user "${json.id}" (${json.karma ?? 0} karma).`,
        note: 'Verified via Hacker News official Firebase API.',
      });
    } catch {
      // fall through
    }
  }
  return finalizePlatformResult({
    platformId: 'hackernews',
    platform: 'Hacker News',
    category: 'Community & Publishing',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'unverified',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'Hacker News Official Firebase API',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Hacker News returned HTTP ${res.status}.`,
    note: 'Hacker News API unavailable.',
  });
}

// 13. DEV Community (Official REST API)
async function checkDevTo(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://dev.to/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://dev.to/api/users/by_username?url=${encodeURIComponent(username)}`,
    {},
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as Record<string, unknown>;
      const bio = typeof json.summary === 'string' && json.summary ? json.summary : null;
      const website = typeof json.website_url === 'string' && json.website_url ? json.website_url : null;
      const avatarUrl = typeof json.profile_image === 'string' ? json.profile_image : null;
      const location = typeof json.location === 'string' && json.location ? json.location : null;
      return finalizePlatformResult({
        platformId: 'devto',
        platform: 'DEV Community',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'DEV Community Public API',
        provider: 'official_api',
        displayName: typeof json.name === 'string' ? json.name : username,
        bio,
        avatarUrl,
        location,
        metadata: [{ label: 'User ID', value: String(json.id ?? '') }],
        extractedLinks: extractUrlsFromText([bio, website].filter(Boolean).join(' ')),
        publicMetrics: typeof json.joined_at === 'string' ? `Joined ${json.joined_at}` : null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `DEV API confirmed user ID ${json.id} (@${json.username || username}).`,
        note: 'Verified via DEV Community public API.',
      });
    } catch {
      // fall through
    }
  }
  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'devto',
      platform: 'DEV Community',
      category: 'Code & Developer',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'official_api',
      verification_method: 'DEV Community Public API',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'DEV Community API returned HTTP 404.',
      note: 'No DEV Community profile found.',
    });
  }
  return finalizePlatformResult({
    platformId: 'devto',
    platform: 'DEV Community',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'DEV Community Public API',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `DEV API returned HTTP ${res.status}.`,
    note: 'DEV Community API unavailable.',
  });
}

// 14. Keybase (Official Lookup API)
async function checkKeybase(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://keybase.io/${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encodeURIComponent(username)}`,
    {},
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as { them?: Array<Record<string, unknown> | null> };
      const profile = Array.isArray(json.them) ? json.them[0] : null;
      if (profile && typeof profile === 'object') {
        const prof = profile.profile as Record<string, unknown> | undefined;
        const bio = typeof prof?.bio === 'string' && prof.bio ? prof.bio : null;
        const location = typeof prof?.location === 'string' && prof.location ? prof.location : null;
        const pictures = profile.pictures as Record<string, { url?: string }> | undefined;
        const avatarUrl = pictures?.primary?.url || null;
        return finalizePlatformResult({
          platformId: 'keybase',
          platform: 'Keybase',
          category: 'Cryptographic Identity',
          searchedUsername: username,
          profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'official_api',
          verification_method: 'Keybase Public Lookup API v1.0',
          provider: 'official_api',
          displayName: typeof prof?.full_name === 'string' && prof.full_name ? prof.full_name : username,
          bio,
          avatarUrl,
          location,
          metadata: [{ label: 'Identity ID', value: String(profile.id || username) }],
          extractedLinks: extractUrlsFromText(bio),
          publicMetrics: 'Public PGP/identity proof directory',
          createdAt: null,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `Keybase lookup API returned identity record ID ${profile.id || username}.`,
          note: 'Verified via Keybase public lookup API.',
        });
      }
      return finalizePlatformResult({
        platformId: 'keybase',
        platform: 'Keybase',
        category: 'Cryptographic Identity',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'Keybase Public Lookup API v1.0',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'Keybase lookup returned empty profile slot [null].',
        note: 'No Keybase identity found.',
      });
    } catch {
      // fall through
    }
  }
  return finalizePlatformResult({
    platformId: 'keybase',
    platform: 'Keybase',
    category: 'Cryptographic Identity',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'Keybase Public Lookup API v1.0',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `Keybase returned HTTP ${res.status}.`,
    note: 'Keybase API unavailable.',
  });
}

// 15. npm Registry (Official Maintainer API)
async function checkNpm(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://www.npmjs.com/~${encodeURIComponent(username)}`;
  const res = await fetchWithTimeout(
    `https://registry.npmjs.org/-/v1/search?text=maintainer:${encodeURIComponent(username)}&size=1`,
    {},
    6500
  );

  if (res.status === 200) {
    try {
      const json = JSON.parse(res.text) as { total?: number };
      if (typeof json.total === 'number' && json.total > 0) {
        return finalizePlatformResult({
          platformId: 'npm',
          platform: 'npm Registry',
          category: 'Code & Developer',
          searchedUsername: username,
          profileUrl,
          status: 'found',
          httpStatus: 200,
          method: 'official_api',
          verification_method: 'npm Registry Maintainer Search API',
          provider: 'official_api',
          displayName: username,
          bio: null,
          metadata: [{ label: 'Published Packages', value: String(json.total) }],
          extractedLinks: [],
          publicMetrics: `${json.total} published package(s)`,
          createdAt: null,
          checkedAt,
          latencyMs: Date.now() - start,
          attempts: attempt,
          evidence: `npm search API confirmed ${json.total} package(s) maintained by ${username}.`,
          note: 'Verified via npm registry maintainer search API.',
        });
      }
      return finalizePlatformResult({
        platformId: 'npm',
        platform: 'npm Registry',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl,
        status: 'not_found',
        httpStatus: 200,
        method: 'official_api',
        verification_method: 'npm Registry Maintainer Search API',
        provider: 'official_api',
        displayName: null,
        bio: null,
        extractedLinks: [],
        publicMetrics: null,
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: 'npm maintainer search returned 0 packages.',
        note: 'No public npm packages maintained by this handle.',
      });
    } catch {
      // fall through
    }
  }
  return finalizePlatformResult({
    platformId: 'npm',
    platform: 'npm Registry',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'official_api',
    verification_method: 'npm Registry Maintainer Search API',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `npm returned HTTP ${res.status}.`,
    note: 'npm registry unavailable.',
  });
}

// 16. PyPI (Public Profile HTML Verification)
async function checkPyPi(username: string, attempt: number): Promise<UsernamePlatformResult> {
  const start = Date.now();
  const checkedAt = new Date().toISOString();
  const profileUrl = `https://pypi.org/user/${encodeURIComponent(username)}/`;
  const res = await fetchWithTimeout(profileUrl, {}, 6500);

  if (res.status === 200) {
    const title = extractTitle(res.text);
    if (title.toLowerCase().includes('profile of') || res.text.includes('author-profile')) {
      return finalizePlatformResult({
        platformId: 'pypi',
        platform: 'PyPI',
        category: 'Code & Developer',
        searchedUsername: username,
        profileUrl,
        status: 'found',
        httpStatus: 200,
        method: 'public_profile_html',
        verification_method: 'PyPI Maintainer Profile Verification',
        provider: 'official_api',
        displayName: username,
        bio: null,
        extractedLinks: [],
        publicMetrics: 'Public Python package maintainer profile',
        createdAt: null,
        checkedAt,
        latencyMs: Date.now() - start,
        attempts: attempt,
        evidence: `PyPI confirmed profile title "${title || 'author-profile'}".`,
        note: 'Verified via PyPI public maintainer page.',
      });
    }
    return finalizePlatformResult({
      platformId: 'pypi',
      platform: 'PyPI',
      category: 'Code & Developer',
      searchedUsername: username,
      profileUrl,
      status: 'unverified',
      httpStatus: 200,
      method: 'public_profile_html',
      verification_method: 'PyPI Maintainer Profile Verification',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: `PyPI returned HTTP 200 without profile marker ("${title}").`,
      note: 'PyPI returned unexpected HTML response.',
    });
  }
  if (res.status === 404) {
    return finalizePlatformResult({
      platformId: 'pypi',
      platform: 'PyPI',
      category: 'Code & Developer',
      searchedUsername: username,
      profileUrl,
      status: 'not_found',
      httpStatus: 404,
      method: 'public_profile_html',
      verification_method: 'PyPI Maintainer Profile Verification',
      provider: 'official_api',
      displayName: null,
      bio: null,
      extractedLinks: [],
      publicMetrics: null,
      createdAt: null,
      checkedAt,
      latencyMs: Date.now() - start,
      attempts: attempt,
      evidence: 'PyPI returned HTTP 404 Not Found.',
      note: 'No PyPI profile found.',
    });
  }
  return finalizePlatformResult({
    platformId: 'pypi',
    platform: 'PyPI',
    category: 'Code & Developer',
    searchedUsername: username,
    profileUrl,
    status: res.status === 0 ? 'error' : 'restricted',
    httpStatus: res.status || null,
    method: 'public_profile_html',
    verification_method: 'PyPI Maintainer Profile Verification',
    provider: 'official_api',
    displayName: null,
    bio: null,
    extractedLinks: [],
    publicMetrics: null,
    createdAt: null,
    checkedAt,
    latencyMs: Date.now() - start,
    attempts: attempt,
    evidence: res.error || `PyPI returned HTTP ${res.status}.`,
    note: 'PyPI unavailable.',
  });
}

export const USERNAME_PROVIDERS: Array<{
  platformId: string;
  platform: string;
  fn: (username: string, attempt: number) => Promise<UsernamePlatformResult>;
}> = [
  { platformId: 'github', platform: 'GitHub', fn: checkGitHub },
  { platformId: 'instagram', platform: 'Instagram', fn: checkInstagram },
  { platformId: 'x', platform: 'X', fn: checkX },
  { platformId: 'youtube', platform: 'YouTube', fn: checkYouTube },
  { platformId: 'tiktok', platform: 'TikTok', fn: checkTikTok },
  { platformId: 'pinterest', platform: 'Pinterest', fn: checkPinterest },
  { platformId: 'telegram', platform: 'Telegram', fn: checkTelegram },
  { platformId: 'reddit', platform: 'Reddit', fn: checkReddit },
  { platformId: 'facebook', platform: 'Facebook', fn: checkFacebook },
  { platformId: 'gitlab', platform: 'GitLab', fn: checkGitLab },
  { platformId: 'codeberg', platform: 'Codeberg', fn: checkCodeberg },
  { platformId: 'hackernews', platform: 'Hacker News', fn: checkHackerNews },
  { platformId: 'devto', platform: 'DEV Community', fn: checkDevTo },
  { platformId: 'keybase', platform: 'Keybase', fn: checkKeybase },
  { platformId: 'npm', platform: 'npm Registry', fn: checkNpm },
  { platformId: 'pypi', platform: 'PyPI', fn: checkPyPi },
];

function convertPythonEventToResult(evt: PythonRunnerEvent, fallbackUsername: string): UsernamePlatformResult | null {
  if (!evt.platform || !evt.platform_id) return null;
  const searchedUsername = evt.username || fallbackUsername;
  const profileUrl = isSafeHttpUrl(evt.profile_url) ? evt.profile_url : '';
  const profile = evt.public_profile_data;
  const status: UsernamePlatformStatus = evt.status || 'error';
  const checkedAt = evt.checked_at || new Date().toISOString();
  const provider = evt.provider === 'sherlock' ? 'sherlock' : 'maigret';

  const metricsParts: string[] = [];
  if (profile?.metadata?.length) {
    for (const m of profile.metadata.slice(0, 3)) {
      if (m.label !== 'Extractor' && m.label !== 'User ID') {
        metricsParts.push(`${m.label}: ${m.value}`);
      }
    }
  }

  return finalizePlatformResult({
    platformId: evt.platform_id,
    platform: evt.platform,
    category: evt.category || 'Social & Web Presence',
    searchedUsername,
    profileUrl,
    status,
    httpStatus: evt.http_status ?? (status === 'found' ? 200 : null),
    method: provider,
    verification_method: evt.verification_method || `${provider === 'maigret' ? 'Maigret' : 'Sherlock'} verification`,
    provider,
    displayName: profile?.display_name || null,
    bio: profile?.bio || null,
    avatarUrl: profile?.avatar_url || null,
    extractedLinks: Array.isArray(profile?.website_links) ? profile.website_links.filter((u) => isSafeHttpUrl(u)) : [],
    publicMetrics: metricsParts.length > 0 ? metricsParts.join(' · ') : null,
    createdAt: profile?.created_at || null,
    public_profile_data: profile,
    checkedAt,
    latencyMs: evt.latency_ms ?? 0,
    attempts: 1,
    evidence: evt.evidence || 'Verified by Python discovery runner.',
    note:
      status === 'restricted'
        ? 'Platform enforced bot protection, login wall, or rate limit.'
        : status === 'unverified'
        ? 'Similar or ambiguous response detected; manual verification required.'
        : evt.evidence || 'Completed discovery check.',
    error_message: evt.error_message ?? null,
  });
}

function mergeProfileData(
  primary: PublicProfileData | undefined,
  secondary: PublicProfileData | undefined
): PublicProfileData | undefined {
  if (!primary) return secondary;
  if (!secondary) return primary;

  const displayName = primary.display_name || secondary.display_name || null;
  const bio = primary.bio || secondary.bio || null;
  const avatarUrl = primary.avatar_url || secondary.avatar_url || null;
  const location = primary.location || secondary.location || null;
  const createdAt = primary.created_at || secondary.created_at || null;
  const websiteLinks = [...new Set([...(primary.website_links || []), ...(secondary.website_links || [])])]
    .filter((u) => isSafeHttpUrl(u))
    .slice(0, 6);

  const metaMap = new Map<string, string>();
  for (const m of [...(primary.metadata || []), ...(secondary.metadata || [])]) {
    if (!metaMap.has(m.label)) metaMap.set(m.label, m.value);
  }
  const metadata = [...metaMap.entries()].slice(0, 8).map(([label, value]) => ({ label, value }));

  const unavailable: string[] = [];
  if (!displayName) unavailable.push('display_name');
  if (!bio) unavailable.push('bio');
  if (!avatarUrl) unavailable.push('avatar_url');
  if (websiteLinks.length === 0) unavailable.push('website_links');
  if (!location) unavailable.push('location');
  if (!createdAt) unavailable.push('created_at');

  return {
    display_name: displayName,
    username: primary.username || secondary.username,
    profile_url: primary.profile_url || secondary.profile_url,
    bio,
    avatar_url: avatarUrl,
    website_links: websiteLinks,
    location,
    created_at: createdAt,
    metadata,
    unavailable_fields: unavailable,
  };
}

function mergeVerificationMethod(a?: string, b?: string): string {
  const parts = [a, b]
    .flatMap((v) => (v ? v.split(' + ') : []))
    .map((s) => s.trim())
    .filter(Boolean);
  return [...new Set(parts)].join(' + ') || 'multi_engine';
}

function arbitratePlatformResults(
  existing: UsernamePlatformResult | undefined,
  incoming: UsernamePlatformResult
): UsernamePlatformResult {
  if (!existing) return incoming;

  const pid = incoming.platformId;
  const isOfficialIncoming = incoming.provider === 'official_api';
  const isOfficialExisting = existing.provider === 'official_api';

  // Same provider update (e.g. Maigret site_result -> site_final with socid-extractor enrichment)
  if (existing.provider === incoming.provider && incoming.provider !== 'hybrid') {
    const mergedProfile = mergeProfileData(incoming.public_profile_data, existing.public_profile_data);
    return {
      ...incoming,
      verification_method: mergeVerificationMethod(incoming.verification_method, existing.verification_method),
      displayName: mergedProfile?.display_name || incoming.displayName || existing.displayName,
      bio: mergedProfile?.bio || incoming.bio || existing.bio,
      avatarUrl: mergedProfile?.avatar_url || incoming.avatarUrl || existing.avatarUrl,
      extractedLinks: mergedProfile?.website_links || incoming.extractedLinks,
      createdAt: mergedProfile?.created_at || incoming.createdAt || existing.createdAt,
      public_profile_data: mergedProfile,
    };
  }

  // Suppress Sherlock false-positive promotion on platforms known to return WAF/generic 200 shells
  if (incoming.provider === 'sherlock' && SHERLOCK_FP_EXCLUSIONS.has(pid)) {
    if (existing.status === 'restricted' || existing.status === 'unverified' || existing.status === 'not_found') {
      return existing;
    }
  }

  // Never let Sherlock override Maigret's explicit bot/WAF/login restriction into FOUND or UNVERIFIED
  if (incoming.provider === 'sherlock' && existing.provider === 'maigret' && existing.status === 'restricted') {
    return existing;
  }

  // Authoritative Node API / specialized verifier wins for API & Contact-shell-guarded platforms
  if (OFFICIAL_API_PLATFORMS.has(pid)) {
    const official = isOfficialIncoming ? incoming : isOfficialExisting ? existing : null;
    const secondary = official === incoming ? existing : incoming;

    if (official) {
      // If Official API hit rate limit/error (or Telegram Contact shell when Maigret got specific channel profile), evaluate fallback carefully
      if (
        (official.status === 'restricted' || official.status === 'error') &&
        secondary.provider === 'maigret' &&
        secondary.status === 'found'
      ) {
        return {
          ...secondary,
          method: 'maigret+official_api',
          provider: 'hybrid',
          verification_method: mergeVerificationMethod(secondary.verification_method, 'API fallback'),
          evidence: `${secondary.evidence} Official API fallback note: ${official.evidence}`,
        };
      }

      const mergedProfile = mergeProfileData(official.public_profile_data, secondary.public_profile_data);
      const corroboration =
        secondary.status === official.status && secondary.provider !== official.provider
          ? ` Corroborated by ${secondary.provider === 'maigret' ? 'Maigret' : 'Sherlock'}.`
          : '';
      return {
        ...official,
        method: secondary.provider === 'maigret' ? 'maigret+official_api' : official.method,
        provider: secondary.provider !== official.provider ? 'hybrid' : official.provider,
        verification_method:
          secondary.provider !== official.provider
            ? mergeVerificationMethod(official.verification_method, secondary.verification_method)
            : official.verification_method,
        displayName: mergedProfile?.display_name || official.displayName,
        bio: mergedProfile?.bio || official.bio,
        avatarUrl: mergedProfile?.avatar_url || official.avatarUrl,
        extractedLinks: mergedProfile?.website_links || official.extractedLinks,
        createdAt: mergedProfile?.created_at || official.createdAt,
        public_profile_data: mergedProfile,
        evidence: `${official.evidence}${corroboration}`,
      };
    }
  }

  // Social / HTML platforms: merge enrichment cleanly across different providers without duplicating methods
  if (existing.status === 'found' && incoming.status !== 'not_found') {
    const mergedProfile = mergeProfileData(existing.public_profile_data, incoming.public_profile_data);
    return {
      ...existing,
      provider: existing.provider !== incoming.provider ? 'hybrid' : existing.provider,
      verification_method:
        existing.provider !== incoming.provider
          ? mergeVerificationMethod(existing.verification_method, incoming.verification_method)
          : existing.verification_method,
      displayName: mergedProfile?.display_name || existing.displayName,
      bio: mergedProfile?.bio || existing.bio,
      avatarUrl: mergedProfile?.avatar_url || existing.avatarUrl,
      extractedLinks: mergedProfile?.website_links || existing.extractedLinks,
      createdAt: mergedProfile?.created_at || existing.createdAt,
      public_profile_data: mergedProfile,
      evidence:
        incoming.status === 'found' && existing.provider !== incoming.provider && !existing.evidence.includes('Cross-verified')
          ? `${existing.evidence} Cross-verified by ${incoming.provider}.`
          : existing.evidence,
    };
  }

  if (incoming.status === 'found' && existing.status !== 'not_found') {
    const mergedProfile = mergeProfileData(incoming.public_profile_data, existing.public_profile_data);
    return {
      ...incoming,
      provider: existing.provider !== incoming.provider ? 'hybrid' : incoming.provider,
      verification_method:
        existing.provider !== incoming.provider
          ? mergeVerificationMethod(incoming.verification_method, existing.verification_method)
          : incoming.verification_method,
      displayName: mergedProfile?.display_name || incoming.displayName,
      bio: mergedProfile?.bio || incoming.bio,
      avatarUrl: mergedProfile?.avatar_url || incoming.avatarUrl,
      extractedLinks: mergedProfile?.website_links || incoming.extractedLinks,
      createdAt: mergedProfile?.created_at || incoming.createdAt,
      public_profile_data: mergedProfile,
      evidence:
        existing.status === 'found' && existing.provider !== incoming.provider && !incoming.evidence.includes('Cross-verified')
          ? `${incoming.evidence} Cross-verified by ${existing.provider}.`
          : incoming.evidence,
    };
  }

  if (incoming.status === 'not_found' && (existing.status === 'unverified' || existing.status === 'restricted')) {
    return incoming;
  }

  return existing;
}

async function runPythonDiscoveryPass(params: {
  username: string;
  scope: UsernameSearchScope;
  onResult: (result: UsernamePlatformResult) => void;
  onInit?: (meta: { totalMaigret: number; maigretVersion: string; sherlockVersion: string | null }) => void;
  signal?: AbortSignal;
}): Promise<{
  available: boolean;
  maigretVersion: string | null;
  sherlockVersion: string | null;
  error: string | null;
}> {
  if (!fs.existsSync(RUNNER_PATH)) {
    return {
      available: false,
      maigretVersion: null,
      sherlockVersion: null,
      error: 'Python Maigret runner script not found on server.',
    };
  }

  if (activePythonJobs >= MAX_CONCURRENT_PYTHON) {
    return {
      available: false,
      maigretVersion: null,
      sherlockVersion: null,
      error: 'Concurrent Maigret scan queue full; falling back to Node official API providers.',
    };
  }

  activePythonJobs += 1;
  const timeoutMs = params.scope === 'expanded' ? 75_000 : 40_000;
  let maigretVersion: string | null = null;
  let sherlockVersion: string | null = null;
  let runnerError: string | null = null;

  try {
    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };

      const child: ChildProcess = spawn(
        PYTHON_BIN,
        [RUNNER_PATH, '--username', params.username, '--mode', params.scope, '--timeout', '6'],
        {
          cwd: PROJECT_ROOT,
          shell: false,
          stdio: ['ignore', 'pipe', 'pipe'],
        }
      );

      const abortHandler = () => {
        child.kill('SIGTERM');
        setTimeout(() => {
          if (!child.killed) child.kill('SIGKILL');
        }, 1200);
        done();
      };

      if (params.signal) {
        if (params.signal.aborted) {
          abortHandler();
          return;
        }
        params.signal.addEventListener('abort', abortHandler, { once: true });
      }

      const hardTimer = setTimeout(() => {
        runnerError = `Python discovery exceeded ${Math.round(timeoutMs / 1000)}s deadline; returned partial verified results.`;
        child.kill('SIGTERM');
        setTimeout(() => {
          if (!child.killed) child.kill('SIGKILL');
        }, 1200);
        done();
      }, timeoutMs);

      if (child.stdout) {
        const rl = readline.createInterface({ input: child.stdout });
        rl.on('line', (line) => {
          const trimmed = line.trim();
          if (!trimmed.startsWith('{')) return;
          try {
            const evt = JSON.parse(trimmed) as PythonRunnerEvent;
            if (evt.event === 'init') {
              maigretVersion = evt.maigret_version || null;
              sherlockVersion = evt.sherlock_available ? evt.sherlock_version || '0.16.2' : null;
              params.onInit?.({
                totalMaigret: evt.total_maigret || 36,
                maigretVersion: maigretVersion || '0.6.7',
                sherlockVersion,
              });
            } else if (evt.event === 'site_result' || evt.event === 'site_final' || evt.event === 'sherlock_result') {
              const converted = convertPythonEventToResult(evt, params.username);
              if (converted) {
                params.onResult(converted);
              }
            } else if (evt.event === 'fatal' && evt.error) {
              runnerError = evt.error;
            }
          } catch {
            // ignore non-JSON line
          }
        });
      }

      let stderrTail = '';
      if (child.stderr) {
        child.stderr.on('data', (chunk: Buffer) => {
          stderrTail = (stderrTail + chunk.toString('utf8')).slice(-600);
        });
      }

      child.on('error', (err) => {
        clearTimeout(hardTimer);
        params.signal?.removeEventListener('abort', abortHandler);
        runnerError = err.message;
        done();
      });

      child.on('close', (code) => {
        clearTimeout(hardTimer);
        params.signal?.removeEventListener('abort', abortHandler);
        if (code !== 0 && !runnerError) {
          runnerError = stderrTail.trim() || `Python runner exited with status ${code}.`;
        }
        done();
      });
    });
  } finally {
    activePythonJobs = Math.max(0, activePythonJobs - 1);
  }

  return {
    available: runnerError === null || Boolean(maigretVersion),
    maigretVersion,
    sherlockVersion,
    error: runnerError,
  };
}

function sortPlatforms(list: UsernamePlatformResult[]): UsernamePlatformResult[] {
  const statusRank: Record<UsernamePlatformStatus, number> = {
    found: 0,
    unverified: 1,
    restricted: 2,
    not_found: 3,
    unavailable: 4,
    error: 5,
  };
  return [...list].sort((a, b) => {
    const sa = statusRank[a.status] ?? 9;
    const sb = statusRank[b.status] ?? 9;
    if (sa !== sb) return sa - sb;
    const pa = PRIORITY_PLATFORM_ORDER.indexOf(a.platformId);
    const pb = PRIORITY_PLATFORM_ORDER.indexOf(b.platformId);
    const ra = pa === -1 ? 999 : pa;
    const rb = pb === -1 ? 999 : pb;
    if (ra !== rb) return ra - rb;
    return a.platform.localeCompare(b.platform);
  });
}

export async function analyzeUsername(
  username: string,
  onProgress?: (event: UsernameProgressEvent) => void,
  options: AnalyzeUsernameOptions = {}
): Promise<{
  data: UsernameModuleData;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}> {
  const normalizedUsername = username.trim().replace(/^@+/, '');
  const scope: UsernameSearchScope = options.scope === 'expanded' ? 'expanded' : 'standard';
  const cacheKey = `${normalizedUsername.toLowerCase()}:${scope}`;

  if (!options.refresh) {
    const cached = searchCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      onProgress?.({
        type: 'init',
        totalPlatforms: cached.result.data.platforms.length,
        message: 'Loaded recent verified results from short-lived server cache.',
      });
      for (const p of cached.result.data.platforms) {
        onProgress?.({
          type: 'platform_result',
          totalPlatforms: cached.result.data.platforms.length,
          platformId: p.platformId,
          platform: p.platform,
          result: p,
        });
      }
      return {
        ...cached.result,
        data: {
          ...cached.result.data,
          cached: true,
        },
      };
    }
  }

  const start = Date.now();
  let estimatedTotal = scope === 'expanded' ? 96 : 38;

  onProgress?.({
    type: 'init',
    totalPlatforms: estimatedTotal,
  });

  const mergedMap = new Map<string, UsernamePlatformResult>();

  const ingestResult = (incoming: UsernamePlatformResult) => {
    const updated = arbitratePlatformResults(mergedMap.get(incoming.platformId), incoming);
    mergedMap.set(updated.platformId, updated);
    estimatedTotal = Math.max(estimatedTotal, mergedMap.size);
    onProgress?.({
      type: 'platform_result',
      totalPlatforms: estimatedTotal,
      platformId: updated.platformId,
      platform: updated.platform,
      result: updated,
    });
  };

  // Run official Node API / oEmbed providers + Python Maigret/Sherlock engine concurrently
  const nodePromise = Promise.all(
    USERNAME_PROVIDERS.map(async (provider) => {
      onProgress?.({
        type: 'platform_start',
        totalPlatforms: estimatedTotal,
        platformId: provider.platformId,
        platform: provider.platform,
      });
      const res = await runProviderWithRetry((attempt) => provider.fn(normalizedUsername, attempt));
      ingestResult(res);
    })
  );

  const pythonPromise = runPythonDiscoveryPass({
    username: normalizedUsername,
    scope,
    signal: options.signal,
    onInit: (meta) => {
      estimatedTotal = Math.max(estimatedTotal, meta.totalMaigret + 4);
      onProgress?.({
        type: 'engine_status',
        totalPlatforms: estimatedTotal,
        engine: 'maigret',
        message: `Maigret v${meta.maigretVersion} active (${meta.totalMaigret} sites)${
          meta.sherlockVersion ? ` + Sherlock v${meta.sherlockVersion}` : ''
        }`,
      });
    },
    onResult: (res) => {
      ingestResult(res);
    },
  });

  const [, pythonMeta] = await Promise.all([nodePromise, pythonPromise]);

  const platforms = sortPlatforms([...mergedMap.values()]);
  const foundCount = platforms.filter((p) => p.status === 'found').length;
  const notFoundCount = platforms.filter((p) => p.status === 'not_found').length;
  const restrictedCount = platforms.filter((p) => p.status === 'restricted').length;
  const unverifiedCount = platforms.filter((p) => p.status === 'unverified' || p.status === 'unavailable').length;
  const errorCount = platforms.filter((p) => p.status === 'error').length;
  const durationMs = Date.now() - start;

  const providersUsed = ['Official Platform APIs & HTML Verifiers'];
  if (pythonMeta.maigretVersion) {
    providersUsed.unshift(`Maigret v${pythonMeta.maigretVersion}`);
    recordSourceExecution('maigret_cli', true, durationMs);
  } else {
    recordSourceExecution('maigret_cli', false, durationMs, pythonMeta.error || 'Maigret did not report version');
  }
  if (pythonMeta.sherlockVersion) {
    providersUsed.push(`Sherlock v${pythonMeta.sherlockVersion}`);
    recordSourceExecution('sherlock_cli', true, durationMs);
  }
  const ghPlatform = platforms.find((p) => p.platformId === 'github');
  if (ghPlatform) {
    recordSourceExecution(
      'github_api',
      ghPlatform.status === 'found' || ghPlatform.status === 'not_found',
      ghPlatform.latencyMs,
      ghPlatform.status === 'found' || ghPlatform.status === 'not_found' ? null : ghPlatform.error_message || ghPlatform.note
    );
  }

  const sources: SourceReference[] = platforms.map((p) => ({
    name: p.platform,
    category: p.category,
    status: p.status === 'found' || p.status === 'not_found' ? 'live' : 'unavailable',
    url: p.profileUrl,
    latencyMs: p.latencyMs,
    note: `${p.status.toUpperCase()} (${p.verification_method || p.method}): ${p.evidence}`,
    timestamp: p.checkedAt,
  }));

  const timeline: TimelineEntry[] = [
    {
      step: `Multi-Engine Username Discovery (${scope.toUpperCase()})`,
      status: foundCount + notFoundCount === 0 ? 'unavailable' : 'completed',
      detail: `Checked ${platforms.length} platforms in ${durationMs}ms via ${providersUsed.join(' + ')}: ${foundCount} found, ${notFoundCount} not found, ${restrictedCount} restricted, ${unverifiedCount} unverified, ${errorCount} error(s).${
        pythonMeta.error ? ` Engine note: ${pythonMeta.error}` : ''
      }`,
      timestamp: new Date().toISOString(),
    },
  ];

  const payload = {
    data: {
      username: normalizedUsername,
      normalizedUsername,
      search_scope: scope,
      providers_used: providersUsed,
      totalChecked: platforms.length,
      total_checked: platforms.length,
      foundCount,
      verified_matches: foundCount,
      notFoundCount,
      unverifiedCount,
      unverified_matches: unverifiedCount + restrictedCount,
      restrictedCount,
      restricted_count: restrictedCount,
      errorCount,
      failed_checks: errorCount,
      unavailableCount: unverifiedCount + restrictedCount + errorCount,
      cached: false,
      duration_ms: durationMs,
      platforms,
    },
    sources,
    timeline,
  };

  if (platforms.length > 0 && !pythonMeta.error) {
    if (searchCache.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = searchCache.keys().next().value;
      if (oldestKey) searchCache.delete(oldestKey);
    }
    searchCache.set(cacheKey, {
      expiresAt: Date.now() + CACHE_TTL_MS,
      result: payload,
    });
  }

  return payload;
}

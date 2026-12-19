#!/usr/bin/env python3
"""
OSINTX Multi-Platform Username Discovery & Profile Enrichment Runner
Primary Engine: Maigret (bundled maintained site database + socid-extractor)
Secondary Engine: Sherlock (bundled local data.json corroboration & coverage)
Emits strictly structured NDJSON lines on stdout for Node.js SSE streaming.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

# Keep stdout reserved strictly for machine-readable NDJSON events.
_REAL_STDOUT = sys.stdout
sys.stdout = sys.stderr

import maigret
import maigret.checking
import maigret.maigret
from maigret.notify import QueryNotifyPrint
from maigret.result import MaigretCheckResult, MaigretCheckStatus
from maigret.sites import MaigretDatabase

try:
    import sherlock_project
    from sherlock_project.notify import QueryNotify as SherlockQueryNotify
    from sherlock_project.result import QueryStatus as SherlockQueryStatus
    from sherlock_project.sherlock import sherlock as run_sherlock_search
    from sherlock_project.sites import SitesInformation as SherlockSitesInformation

    SHERLOCK_AVAILABLE = True
except Exception:
    SHERLOCK_AVAILABLE = False

USERNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,37}[a-zA-Z0-9])?$")
URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)

# Core platforms prioritized in every search scope
PINNED_MAIGRET_SITES = [
    "GitHub",
    "Instagram",
    "Twitter",
    "Reddit",
    "YouTube",
    "TikTok",
    "Pinterest",
    "Telegram",
    "Facebook",
    "GitLab",
    "Keybase",
    "DEV Community",
    "HackerNews",
    "Medium",
    "SoundCloud",
    "Twitch",
    "Steam",
    "Docker Hub",
    "Patreon",
    "Tumblr",
    "Vimeo",
    "Spotify",
    "Flickr",
    "SourceForge",
    "Linktree",
    "Wikipedia",
    "Bitbucket",
    "Gravatar",
    "GitHubGist",
    "Launchpad",
    "Substack",
    "Bluesky",
    "Mastodon",
]

# Third-party mirrors/unofficial scraper proxies inside Maigret DB that frequently fail or duplicate
EXCLUDED_MIRROR_NAMES = {
    "nitter",
    "picuki",
    "imginn",
    "gramho",
    "pixwox",
    "dumpor",
    "smihub",
    "memory.lol",
    "tikbuddy",
    "instaprofi.ru",
    "tg.rip",
    "giters.com",
    "vkfaces",
    "reddit search (pushshift)",
    "tiktok online viewer",
    "discord",
}

RESTRICTED_ERROR_TYPES = {
    "Bot protection",
    "Captcha",
    "Access denied",
    "Login required",
    "Rate limited",
    "Censorship",
    "Webgate unavailable",
    "Request blocked",
    "Just a moment: bot redirect challenge",
}

SHERLOCK_PRIORITY_SITES = [
    "GitHub",
    "GitLab",
    "Codeberg",
    "Reddit",
    "Instagram",
    "Twitter",
    "YouTube",
    "TikTok",
    "Pinterest",
    "Telegram",
    "Keybase",
    "npm",
    "PyPI",
    "DEV Community",
    "HackerNews",
    "Medium",
    "SoundCloud",
    "Twitch",
    "Docker Hub",
    "Patreon",
    "Linktree",
]

PLATFORM_ID_MAP = {
    "twitter": "x",
    "x": "x",
    "github": "github",
    "githubgist": "githubgist",
    "instagram": "instagram",
    "reddit": "reddit",
    "youtube": "youtube",
    "tiktok": "tiktok",
    "pinterest": "pinterest",
    "telegram": "telegram",
    "facebook": "facebook",
    "gitlab": "gitlab",
    "codeberg": "codeberg",
    "hackernews": "hackernews",
    "dev community": "devto",
    "dev.to": "devto",
    "keybase": "keybase",
    "npm": "npm",
    "pypi": "pypi",
    "docker hub": "dockerhub",
}


def emit_event(payload: Dict[str, Any]) -> None:
    _REAL_STDOUT.write(json.dumps(payload, ensure_ascii=False) + "\n")
    _REAL_STDOUT.flush()


def normalize_platform_id(name: str) -> str:
    lower = name.strip().lower()
    if lower in PLATFORM_ID_MAP:
        return PLATFORM_ID_MAP[lower]
    return re.sub(r"[^a-z0-9]+", "", lower) or "platform"


def is_safe_http_url(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    val = url.strip()
    if not val or len(val) > 1024:
        return False
    try:
        parsed = urllib.parse.urlparse(val)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def extract_urls(text: Any) -> List[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    found: List[str] = []
    for raw in URL_IN_TEXT_RE.findall(text):
        cleaned = raw.rstrip(".,;!?)")
        if is_safe_http_url(cleaned) and cleaned not in found:
            found.append(cleaned)
    return found[:6]


def infer_category(tags: List[str], site_name: str) -> str:
    tag_set = {str(t).lower() for t in (tags or [])}
    low = site_name.lower()
    if {"coding", "tech", "devel", "git"} & tag_set or any(
        k in low for k in ("github", "gitlab", "codeberg", "dev", "npm", "pypi", "docker", "bitbucket", "sourceforge")
    ):
        return "Code & Developer"
    if {"video", "streaming", "music"} & tag_set or any(
        k in low for k in ("youtube", "tiktok", "twitch", "vimeo", "soundcloud", "spotify")
    ):
        return "Video, Audio & Streaming"
    if {"messaging"} & tag_set or "telegram" in low:
        return "Messaging & Channels"
    if {"forum", "news", "discussion", "writing", "blog"} & tag_set or any(
        k in low for k in ("reddit", "hackernews", "medium", "substack", "tumblr")
    ):
        return "Community & Publishing"
    if {"art", "photo", "design"} & tag_set or any(k in low for k in ("pinterest", "flickr")):
        return "Visual & Design"
    if {"gaming"} & tag_set or "steam" in low:
        return "Gaming & Networks"
    if "keybase" in low:
        return "Cryptographic Identity"
    return "Social & Web Presence"


def build_public_profile_data(
    searched_username: str,
    profile_url: str,
    ids_data: Optional[Dict[str, Any]],
    ids_links: Optional[List[str]] = None,
) -> Dict[str, Any]:
    raw = ids_data if isinstance(ids_data, dict) else {}

    def pick_str(*keys: str) -> Optional[str]:
        for k in keys:
            val = raw.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()[:400]
        return None

    display_name = pick_str("fullname", "name", "full_name", "display_name", "title", "nickname")
    handle = pick_str("username", "login", "handle", "screen_name") or searched_username
    bio = pick_str("bio", "description", "about", "summary", "status", "headline")
    location = pick_str("location", "country", "city", "region")
    created_at = pick_str("created_at", "created", "joined_at", "registered", "registration_date")

    avatar_candidate = pick_str("image", "avatar", "avatar_url", "photo", "picture", "profile_pic")
    avatar_url = avatar_candidate if is_safe_http_url(avatar_candidate) else None

    website_links: List[str] = []
    for k in ("url", "website", "blog", "homepage", "site"):
        v = raw.get(k)
        if is_safe_http_url(v) and v.strip() not in website_links:
            website_links.append(v.strip())
    for link in (ids_links or []):
        if is_safe_http_url(link) and link.strip() not in website_links:
            website_links.append(link.strip())
    for link in extract_urls(bio):
        if link not in website_links:
            website_links.append(link)
    website_links = website_links[:6]

    metadata: List[Dict[str, str]] = []
    metric_keys = [
        ("uid", "User ID"),
        ("follower_count", "Followers"),
        ("followers_count", "Followers"),
        ("following_count", "Following"),
        ("posts_count", "Posts"),
        ("repos_count", "Repositories"),
        ("likes_count", "Likes"),
        ("comments_count", "Comments"),
        ("board_count", "Boards"),
        ("is_verified", "Verified Flag"),
        ("is_protected", "Protected Account"),
        ("latest_activity_at", "Latest Activity"),
        ("_extractor", "Extractor"),
    ]
    seen_labels: Set[str] = set()
    for key, label in metric_keys:
        if key in raw and raw[key] not in (None, "", "None"):
            val_str = str(raw[key]).strip()
            if val_str and label not in seen_labels:
                seen_labels.add(label)
                metadata.append({"label": label, "value": val_str[:120]})

    unavailable_fields: List[str] = []
    if not display_name:
        unavailable_fields.append("display_name")
    if not bio:
        unavailable_fields.append("bio")
    if not avatar_url:
        unavailable_fields.append("avatar_url")
    if not website_links:
        unavailable_fields.append("website_links")
    if not location:
        unavailable_fields.append("location")
    if not created_at:
        unavailable_fields.append("created_at")

    return {
        "display_name": display_name,
        "username": handle,
        "profile_url": profile_url,
        "bio": bio,
        "avatar_url": avatar_url,
        "website_links": website_links,
        "location": location,
        "created_at": created_at,
        "metadata": metadata[:8],
        "unavailable_fields": unavailable_fields,
    }


def classify_maigret_result(
    site_name: str,
    site_obj: Any,
    res: MaigretCheckResult,
    http_status: Optional[int],
    is_similar: bool,
    ids_links: Optional[List[str]] = None,
) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    check_type = getattr(site_obj, "check_type", "unknown") if site_obj else "unknown"
    tags = list(getattr(site_obj, "tags", []) or []) if site_obj else list(getattr(res, "tags", []) or [])
    profile_url = res.site_url_user or (getattr(site_obj, "url_main", "") if site_obj else "")
    platform_id = normalize_platform_id(site_name)

    err_obj = getattr(res, "error", None)
    err_type = getattr(err_obj, "type", "") if err_obj else ""
    err_desc = getattr(err_obj, "desc", "") if err_obj else ""
    err_str = str(err_obj).strip() if err_obj else ""

    status = "error"
    evidence = ""
    error_message: Optional[str] = None
    verification_method = f"Maigret ({check_type})"

    if res.status == MaigretCheckStatus.CLAIMED:
        url_main = str(getattr(site_obj, "url_main", "") if site_obj else "").rstrip("/")
        if is_similar:
            status = "unverified"
            evidence = f"Maigret flagged similar/fuzzy username pattern via {check_type} (requires manual review)."
        elif url_main and profile_url.rstrip("/") == url_main:
            status = "unverified"
            evidence = f"Maigret matched {site_name} via {check_type} without a distinct public profile URL."
        else:
            status = "found"
            extracted_count = len([k for k in (res.ids_data or {}).keys() if k != "_extractor"])
            if extracted_count > 0:
                verification_method = f"Maigret ({check_type} + socid-extractor)"
                evidence = f"Maigret verified profile via {check_type} check (HTTP {http_status or '200'}) and extracted {extracted_count} public field(s)."
            else:
                evidence = f"Maigret verified profile markers via {check_type} check (HTTP {http_status or '200'})."
    elif res.status == MaigretCheckStatus.AVAILABLE:
        status = "not_found"
        evidence = f"Maigret confirmed username absent via {check_type} signature (HTTP {http_status or 'N/A'})."
    elif res.status == MaigretCheckStatus.ILLEGAL:
        status = "not_found"
        evidence = f"Username syntax disallowed by {site_name} format validation rules."
    else:
        # UNKNOWN -> distinguish restricted (WAF/bot/captcha/login/rate limit) vs error (timeout/DNS/5xx)
        lower_err = err_str.lower()
        is_restricted = (
            err_type in RESTRICTED_ERROR_TYPES
            or (http_status in (401, 403, 429, 451))
            or any(
                tok in lower_err
                for tok in ("bot protection", "captcha", "access denied", "login", "rate limit", "cloudflare", "forbidden", "blocked")
            )
        )
        if is_restricted:
            status = "restricted"
            error_message = err_str or f"HTTP {http_status} restriction"
            evidence = f"Platform restricted automated verification: {err_str or f'HTTP {http_status}'}."
        else:
            status = "error"
            error_message = err_str or (f"HTTP {http_status}" if http_status else "Request timeout or connection failure")
            evidence = f"Check failed: {error_message}."

    profile_data = build_public_profile_data(
        res.username,
        profile_url,
        res.ids_data if status == "found" else None,
        ids_links if status == "found" else None,
    )

    return {
        "platform": site_name,
        "platform_id": platform_id,
        "category": infer_category(tags, site_name),
        "username": res.username,
        "profile_url": profile_url,
        "status": status,
        "http_status": http_status,
        "verification_method": verification_method,
        "provider": "maigret",
        "is_similar": bool(is_similar),
        "check_type": check_type,
        "public_profile_data": profile_data,
        "evidence": evidence,
        "checked_at": now_iso,
        "error_message": error_message,
    }


class StreamingMaigretNotify(QueryNotifyPrint):
    def __init__(self, site_dict: Dict[str, Any], start_ts: float):
        super().__init__(verbose=False, print_found_only=False, skip_check_errors=False, color=False, silent=True)
        self.site_dict = site_dict
        self.start_ts = start_ts
        self.emitted_counts: Dict[str, int] = {}

    def update(self, result: MaigretCheckResult, is_similar: bool = False):
        if not isinstance(result, MaigretCheckResult):
            return
        site_obj = None
        for key, candidate in self.site_dict.items():
            if key == result.site_name or getattr(candidate, "pretty_name", "") == result.site_name:
                site_obj = candidate
                break

        payload = classify_maigret_result(
            site_name=result.site_name,
            site_obj=site_obj,
            res=result,
            http_status=None,
            is_similar=is_similar,
        )
        payload["event"] = "site_result"
        payload["latency_ms"] = int((time.time() - self.start_ts) * 1000)
        emit_event(payload)


class StreamingSherlockNotify(SherlockQueryNotify if SHERLOCK_AVAILABLE else object):
    def __init__(self, start_ts: float):
        if SHERLOCK_AVAILABLE:
            super().__init__()
        self.start_ts = start_ts
        self.results: List[Dict[str, Any]] = []

    def update(self, result: Any):
        if not SHERLOCK_AVAILABLE:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        site_name = str(getattr(result, "site_name", "Unknown"))
        profile_url = str(getattr(result, "site_url_user", ""))
        raw_status = getattr(result, "status", None)
        context = getattr(result, "context", None)
        query_time = getattr(result, "query_time", None)

        if raw_status == SherlockQueryStatus.CLAIMED:
            status = "found"
            evidence = f"Sherlock confirmed profile existence at {profile_url}."
            error_message = None
        elif raw_status in (SherlockQueryStatus.AVAILABLE, SherlockQueryStatus.ILLEGAL):
            status = "not_found"
            evidence = "Sherlock confirmed handle is absent."
            error_message = None
        elif raw_status == SherlockQueryStatus.WAF:
            status = "restricted"
            error_message = str(context or "WAF / anti-bot challenge detected")
            evidence = f"Sherlock encountered WAF/anti-bot block: {error_message}."
        else:
            ctx_str = str(context or "Request failed")
            lower_ctx = ctx_str.lower()
            if any(k in lower_ctx for k in ("403", "429", "captcha", "cloudflare", "bot", "forbidden", "waf")):
                status = "restricted"
            else:
                status = "error"
            error_message = ctx_str
            evidence = f"Sherlock check incomplete: {ctx_str}."

        rec = {
            "event": "sherlock_result",
            "platform": site_name,
            "platform_id": normalize_platform_id(site_name),
            "category": infer_category([], site_name),
            "username": str(getattr(result, "username", "")),
            "profile_url": profile_url,
            "status": status,
            "http_status": None,
            "verification_method": "Sherlock signature check",
            "provider": "sherlock",
            "is_similar": False,
            "check_type": "sherlock",
            "public_profile_data": build_public_profile_data(str(getattr(result, "username", "")), profile_url, None),
            "evidence": evidence,
            "checked_at": now_iso,
            "latency_ms": int((query_time or 0) * 1000) or int((time.time() - self.start_ts) * 1000),
            "error_message": error_message,
        }
        self.results.append(rec)
        emit_event(rec)


def select_maigret_sites(db: MaigretDatabase, mode: str) -> Dict[str, Any]:
    all_sites = db.sites_dict
    selected: Dict[str, Any] = {}

    def is_eligible(name: str, site: Any) -> bool:
        if getattr(site, "disabled", False):
            return False
        if getattr(site, "source", None):
            return False
        if name.strip().lower() in EXCLUDED_MIRROR_NAMES:
            return False
        if name.strip().lower().startswith("op.gg lol "):
            return False
        # Skip search-query URL templates and insecure non-HTTPS entries
        url_main = str(getattr(site, "url_main", ""))
        url_tpl = str(getattr(site, "url", ""))
        if not url_main.startswith("https://"):
            return False
        if "search?q=" in url_tpl or "?q={username}" in url_tpl:
            return False
        return True

    # 1. Include pinned core social/developer platforms first
    for pinned in PINNED_MAIGRET_SITES:
        site = all_sites.get(pinned)
        if site and is_eligible(pinned, site):
            selected[pinned] = site

    # 2. Fill remaining quota with Maigret's Alexa/popularity-ranked database
    target_total = 36 if mode == "standard" else 96
    ranked = db.ranked_sites_dict(top=220, id_type="username")
    for name, site in ranked.items():
        if len(selected) >= target_total:
            break
        if name not in selected and is_eligible(name, site):
            selected[name] = site

    return selected


def build_sherlock_subset(target_names: Set[str]) -> Dict[str, Dict[str, Any]]:
    if not SHERLOCK_AVAILABLE:
        return {}
    sh_path = os.path.join(os.path.dirname(sherlock_project.__file__), "resources", "data.json")
    info = SherlockSitesInformation(data_file_path=sh_path, honor_exclusions=False)
    site_data: Dict[str, Dict[str, Any]] = {}
    for name, site_info in info.sites.items():
        if name in target_names or normalize_platform_id(name) in {normalize_platform_id(t) for t in target_names}:
            site_data[name] = {
                "url": site_info.url_home,
                "urlMain": site_info.url_home,
                "urlProbe": getattr(site_info, "url_probe", None),
                "username_claimed": site_info.username_claimed,
                "information": site_info.information,
                "isNSFW": site_info.is_nsfw,
                **site_info.information,
            }
    return site_data


async def execute_runner(args: argparse.Namespace) -> int:
    start_ts = time.time()
    username = args.username.strip()
    if not USERNAME_RE.match(username):
        emit_event({"event": "fatal", "error": "Invalid username format."})
        return 2

    db_path = os.path.join(os.path.dirname(maigret.__file__), "resources", "data.json")
    db = MaigretDatabase().load_from_path(db_path)
    site_dict = select_maigret_sites(db, args.mode)

    logger = logging.getLogger("osintx_maigret")
    logger.setLevel(logging.CRITICAL)
    logger.disabled = True

    emit_event(
        {
            "event": "init",
            "username": username,
            "mode": args.mode,
            "total_maigret": len(site_dict),
            "maigret_version": getattr(maigret, "__version__", "0.6.7"),
            "sherlock_available": SHERLOCK_AVAILABLE and not args.no_sherlock,
            "sherlock_version": getattr(sherlock_project, "__version__", "0.16.2") if SHERLOCK_AVAILABLE else None,
            "sites": [
                {
                    "platform": name,
                    "platform_id": normalize_platform_id(name),
                    "category": infer_category(list(getattr(site, "tags", []) or []), name),
                }
                for name, site in site_dict.items()
            ],
        }
    )

    notifier = StreamingMaigretNotify(site_dict=site_dict, start_ts=start_ts)
    maigret_results: Dict[str, Any] = {}

    await maigret.checking.maigret(
        username=username,
        site_dict=site_dict,
        logger=logger,
        query_notify=notifier,
        timeout=args.timeout,
        retries=1,
        is_parsing_enabled=True,
        is_enrich_enabled=False,
        max_connections=24,
        dns_resolver="threaded",
        no_progressbar=True,
        output_container=maigret_results,
    )

    # Emit consolidated final records from Maigret results (includes http_status + ids_links)
    restricted_or_missing_names: Set[str] = {"Codeberg", "npm", "PyPI", "Linktree", "GitLab", "Keybase", "DEV Community"}
    for site_name, entry in maigret_results.items():
        if not isinstance(entry, dict):
            continue
        res_obj = entry.get("status")
        if not isinstance(res_obj, MaigretCheckResult):
            continue
        site_obj = entry.get("site") or site_dict.get(site_name)
        http_status = entry.get("http_status")
        is_similar = bool(entry.get("is_similar", False))
        ids_links = entry.get("ids_links") if isinstance(entry.get("ids_links"), list) else []

        final_payload = classify_maigret_result(
            site_name=site_name,
            site_obj=site_obj,
            res=res_obj,
            http_status=http_status,
            is_similar=is_similar,
            ids_links=ids_links,
        )
        final_payload["event"] = "site_final"
        final_payload["latency_ms"] = int((time.time() - start_ts) * 1000)
        emit_event(final_payload)

        if final_payload["status"] in ("restricted", "error", "unverified"):
            restricted_or_missing_names.add(site_name)

    # Secondary Sherlock pass on targeted fallback/corroboration sites
    if SHERLOCK_AVAILABLE and not args.no_sherlock:
        subset_targets = restricted_or_missing_names | set(SHERLOCK_PRIORITY_SITES[:10])
        sherlock_sites = build_sherlock_subset(subset_targets)
        if sherlock_sites:
            sh_notify = StreamingSherlockNotify(start_ts=start_ts)
            try:
                await asyncio.to_thread(
                    run_sherlock_search,
                    username,
                    sherlock_sites,
                    sh_notify,
                    False,
                    None,
                    max(4, min(args.timeout, 7)),
                )
            except Exception as sh_err:
                emit_event({"event": "sherlock_warning", "message": str(sh_err)})

    emit_event(
        {
            "event": "complete",
            "duration_ms": int((time.time() - start_ts) * 1000),
            "maigret_checked": len(maigret_results),
        }
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OSINTX Maigret/Sherlock Username Runner")
    parser.add_argument("--username", required=True, help="Normalized username to search")
    parser.add_argument("--mode", choices=["standard", "expanded"], default="standard")
    parser.add_argument("--timeout", type=int, default=7)
    parser.add_argument("--no-sherlock", action="store_true")
    args = parser.parse_args()
    return asyncio.run(execute_runner(args))


if __name__ == "__main__":
    sys.exit(main())

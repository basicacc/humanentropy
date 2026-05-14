#!/usr/bin/env python3
"""
scripts/benign_traffic.py — Realistic benign traffic generator for HumanEntropy.

Simulates a full range of human online behavior:
  - Web browsing (news, tech, social, reference)
  - Video watching (YouTube-style chunk fetching pattern)
  - Audio streaming (Spotify/SoundCloud-style smaller chunks)
  - Social media scrolling (Reddit, Hacker News infinite scroll)
  - File downloads (packages, releases, ISOs)
  - Email checking (periodic small polling)
  - Code browsing (GitHub with API calls)
  - Live/gaming sites (frequent small polling requests)
  - Search queries
  - Multiple concurrent browser tabs (parallel sessions)
  - Background OS traffic (package manager, DNS-over-HTTPS, telemetry)

Usage:
    python scripts/benign_traffic.py --duration 3600 --tabs 3 --verbose
"""

import argparse
import random
import sys
import threading
import time
from math import log
from urllib.parse import urlparse

import requests

# ---------------------------------------------------------------------------
# Site pools — organized by category and response size
# ---------------------------------------------------------------------------

# Large HTML pages (50KB – 700KB): main navigation pages
SITES_NEWS = [
    "https://news.ycombinator.com",
    "https://lobste.rs",
    "https://www.bbc.com/news",
    "https://www.theguardian.com",
    "https://blog.cloudflare.com",
    "https://arstechnica.com",
    "https://www.wired.com",
    "https://techcrunch.com",
    "https://www.technologyreview.com",
    "https://www.theregister.com",
    "https://slashdot.org",
]

SITES_REFERENCE = [
    "https://en.wikipedia.org/wiki/Main_Page",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://en.wikipedia.org/wiki/Computer_network",
    "https://en.wikipedia.org/wiki/Python_(programming_language)",
    "https://en.wikipedia.org/wiki/Cryptography",
    "https://en.wikipedia.org/wiki/Deep_learning",
    "https://en.wikipedia.org/wiki/Internet_protocol_suite",
    "https://en.wikipedia.org/wiki/Linux",
    "https://en.wikipedia.org/wiki/Artificial_intelligence",
    "https://en.wikipedia.org/wiki/Computer_security",
    "https://en.wikipedia.org/wiki/Network_packet",
    "https://en.wikipedia.org/wiki/Firewall_(computing)",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
    "https://docs.python.org/3/library/index.html",
    "https://docs.python.org/3/tutorial/index.html",
    "https://www.python.org/downloads/",
]

SITES_CODE = [
    "https://github.com",
    "https://github.com/trending",
    "https://github.com/trending/python",
    "https://github.com/torvalds/linux",
    "https://github.com/python/cpython",
    "https://github.com/numpy/numpy",
    "https://github.com/tensorflow/tensorflow",
    "https://github.com/pytorch/pytorch",
    "https://github.com/scikit-learn/scikit-learn",
    "https://github.com/pallets/flask",
    "https://github.com/psf/requests",
    "https://docs.github.com/en",
    "https://gitlab.com/explore",
    "https://stackoverflow.com",
    "https://stackoverflow.com/questions",
    "https://stackoverflow.com/questions/tagged/python",
    "https://stackoverflow.com/questions/tagged/networking",
    "https://stackoverflow.com/questions/tagged/machine-learning",
]

SITES_SOCIAL = [
    "https://www.reddit.com",
    "https://www.reddit.com/r/programming",
    "https://www.reddit.com/r/netsec",
    "https://www.reddit.com/r/MachineLearning",
    "https://www.reddit.com/r/linux",
    "https://www.reddit.com/r/Python",
    "https://www.reddit.com/r/cybersecurity",
]

SITES_VIDEO = [
    # YouTube-style: page HTML only (actual video needs browser)
    "https://www.youtube.com",
    "https://www.youtube.com/feed/trending",
    "https://www.twitch.tv",
    "https://www.twitch.tv/directory",
    "https://vimeo.com",
]

SITES_AUDIO = [
    "https://soundcloud.com",
    "https://soundcloud.com/discover",
    "https://open.spotify.com",
    "https://music.youtube.com",
    "https://bandcamp.com",
    "https://www.last.fm",
]

SITES_SHOPPING = [
    "https://www.amazon.com",
    "https://www.ebay.com",
    "https://store.steampowered.com",
    "https://www.newegg.com",
    "https://www.target.com",
]

SITES_WORK = [
    "https://mail.google.com",
    "https://calendar.google.com",
    "https://drive.google.com",
    "https://notion.so",
    "https://trello.com",
]

ALL_SITES = (
    SITES_NEWS + SITES_REFERENCE + SITES_CODE +
    SITES_SOCIAL + SITES_VIDEO + SITES_AUDIO +
    SITES_SHOPPING + SITES_WORK
)

# Resource pool: varied sizes fetched during page load bursts
# Deliberately includes tiny (1KB), small (5-50KB), medium (50-200KB), large (200KB+)
RESOURCE_POOL = [
    # Tiny API/JSON (~1-10KB)
    "https://api.github.com/repos/torvalds/linux",
    "https://api.github.com/repos/python/cpython",
    "https://api.github.com/repos/numpy/numpy",
    "https://api.github.com/repos/pallets/flask",
    "https://api.github.com/repos/psf/requests",
    "https://api.github.com/repos/pytorch/pytorch",
    "https://pypi.org/pypi/pip/json",
    "https://pypi.org/pypi/setuptools/json",
    # Small text/plain (~5-50KB)
    "http://deb.debian.org/debian/dists/stable/Release",
    "http://security.debian.org/debian-security/dists/stable-security/Release",
    "https://en.wikipedia.org/wiki/Networking",
    "https://news.ycombinator.com/rss",
    "https://lobste.rs/rss",
    # Medium HTML/JSON (~50-200KB)
    "https://pypi.org/simple/requests/",
    "https://pypi.org/simple/numpy/",
    "https://pypi.org/simple/flask/",
    "https://pypi.org/simple/scipy/",
    "https://pypi.org/simple/pandas/",
    "https://pypi.org/pypi/requests/json",
    "https://pypi.org/pypi/flask/json",
    "https://pypi.org/pypi/numpy/json",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://en.wikipedia.org/wiki/Computer_network",
    "https://news.ycombinator.com",
    "https://lobste.rs",
    # Large HTML (~200-700KB)
    "https://en.wikipedia.org/wiki/Python_(programming_language)",
    "https://en.wikipedia.org/wiki/Artificial_intelligence",
    "https://en.wikipedia.org/wiki/Deep_learning",
    "https://github.com/torvalds/linux",
    "https://github.com/python/cpython",
    "https://github.com/trending",
    "https://stackoverflow.com/questions",
    # Very large (~500KB-2MB)
    "https://pypi.org/simple/torch/",
    "https://pypi.org/simple/tensorflow/",
    "https://pypi.org/simple/boto3/",
    "https://en.wikipedia.org/wiki/Linux",
    "https://en.wikipedia.org/wiki/Cryptography",
]

# URLs used for video chunk simulation (large files fetched in byte ranges)
# These are real files that support Range requests
VIDEO_CHUNK_SOURCES = [
    "http://deb.debian.org/debian/dists/stable/main/binary-amd64/Packages.gz",
    "http://deb.debian.org/debian/dists/testing/main/binary-amd64/Packages.gz",
    "http://deb.debian.org/debian/dists/unstable/main/binary-amd64/Packages.gz",
    "https://pypi.org/simple/torch/",  # large index
    "https://pypi.org/simple/tensorflow/",
]

# Small URLs for audio chunk simulation
AUDIO_CHUNK_SOURCES = [
    "https://pypi.org/simple/numpy/",
    "https://pypi.org/simple/scipy/",
    "https://pypi.org/simple/requests/",
    "https://pypi.org/pypi/flask/json",
    "https://api.github.com/repos/numpy/numpy",
]

# Background OS traffic
BACKGROUND_URLS = [
    "https://pypi.org/pypi/pip/json",
    "https://api.github.com/repos/python/cpython/tags?per_page=1",
    "http://deb.debian.org/debian/dists/stable/Release",
    "http://security.debian.org/debian-security/dists/stable-security/Release",
    "https://pypi.org/pypi/setuptools/json",
    "https://pypi.org/pypi/wheel/json",
    "https://api.github.com/repos/pypa/pip/tags?per_page=1",
    "https://lobste.rs/rss",
    "https://news.ycombinator.com/rss",
    # Simulates DNS-over-HTTPS resolver pings
    "https://cloudflare-dns.com/dns-query?name=github.com&type=A&ct=application/dns-json",
    "https://cloudflare-dns.com/dns-query?name=pypi.org&type=A&ct=application/dns-json",
]

# Reddit-style API endpoints for infinite scroll simulation
REDDIT_API = [
    "https://www.reddit.com/r/programming.json?limit=25",
    "https://www.reddit.com/r/netsec.json?limit=25",
    "https://www.reddit.com/r/MachineLearning.json?limit=25",
    "https://www.reddit.com/r/linux.json?limit=25",
    "https://www.reddit.com/r/Python.json?limit=25",
    "https://www.reddit.com/r/cybersecurity.json?limit=25",
]

# ---------------------------------------------------------------------------
# Global stats (thread-safe)
# ---------------------------------------------------------------------------

_lock = threading.Lock()
_stats = {"requests": 0, "bytes": 0, "pauses": [], "errors": 0}
_start_time = None


def _record(size=0, pause=None, error=False):
    with _lock:
        if size:
            _stats["requests"] += 1
            _stats["bytes"] += size
        if pause is not None:
            _stats["pauses"].append(pause)
        if error:
            _stats["errors"] += 1


# ---------------------------------------------------------------------------
# HTTP session — shared across threads
# ---------------------------------------------------------------------------

_session = requests.Session()
_session.headers.update({
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
})


def _fetch(url, timeout=10, headers=None, verbose=False, tag="fetch"):
    """Fetch a URL, record stats, return response or None."""
    try:
        h = dict(_session.headers)
        if headers:
            h.update(headers)
        # Partial byte-range requests should not negotiate compressed
        # responses: decoding a truncated gzip/br body commonly raises
        # ContentDecodingError even when the server accepts the range.
        if "Range" in h:
            h["Accept-Encoding"] = "identity"

        parsed = urlparse(url)
        if parsed.netloc == "cloudflare-dns.com" and parsed.path == "/dns-query":
            h["Accept"] = "application/dns-json"

        resp = _session.get(url, timeout=timeout, headers=h,
                            allow_redirects=True, stream=False)
        size = len(resp.content)
        _record(size=size)
        if verbose:
            print(f"  [{tag}] {resp.status_code} {url[:80]} ({size//1024}KB)")
        return resp
    except Exception as e:
        _record(error=True)
        if verbose:
            print(f"  [{tag}] ERR {url[:60]}: {type(e).__name__}")
        return None


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _lognormal(mu, sigma):
    return max(0.3, random.lognormvariate(log(max(mu, 0.5)), sigma))


def _sleep(seconds, deadline=None):
    """Sleep for `seconds`, but not past `deadline`."""
    if deadline is not None:
        seconds = min(seconds, max(0, deadline - time.time()))
    if seconds > 0:
        time.sleep(seconds)


# ---------------------------------------------------------------------------
# Behavior: standard page load burst
# ---------------------------------------------------------------------------

def _page_burst(base_url, n, deadline, verbose=False):
    """
    Simulate browser loading a page + N linked resources.
    Each resource is a DIFFERENT URL from the pool → varied payload sizes.
    """
    _fetch(base_url, verbose=verbose, tag="page")
    _sleep(random.uniform(0.01, 0.06), deadline)

    pool = RESOURCE_POOL.copy()
    random.shuffle(pool)
    for url in pool[:max(0, n - 1)]:
        if time.time() >= deadline:
            break
        _fetch(url, verbose=verbose, tag="res")
        _sleep(random.uniform(0.01, 0.09), deadline)


# ---------------------------------------------------------------------------
# Behavior: video watching
# ---------------------------------------------------------------------------

def simulate_video(duration, deadline, verbose=False):
    """
    YouTube/Twitch-style video session.

    Pattern:
      1. Load the video page (large HTML)
      2. Fetch manifest (medium JSON/text)
      3. Buffer fill loop: every 2-4s, fetch a large "chunk" using Range header
         to get a different byte slice each time → varied sizes, regular-ish
         timing with jitter (buffering, seeks, quality switches)
      4. Occasional seeks: jump position → burst of 3-5 chunks
      5. Occasional quality switch: pause 0.5-2s, new chunk size
    """
    if verbose:
        print(f"[video] Starting video session ({duration:.0f}s)")

    # Step 1: load the video page
    page = random.choice(SITES_VIDEO)
    _fetch(page, verbose=verbose, tag="video-page")
    _sleep(random.uniform(0.5, 2.0), deadline)

    # Step 2: manifest fetch (small)
    _fetch(random.choice(RESOURCE_POOL[:8]), timeout=8, verbose=verbose, tag="manifest")
    _sleep(random.uniform(0.1, 0.5), deadline)

    # Step 3: chunk buffering loop
    chunk_source = random.choice(VIDEO_CHUNK_SOURCES)
    chunk_size = random.randint(256, 1024) * 1024  # 256KB–1MB per chunk
    offset = 0
    end_time = min(time.time() + duration, deadline)
    quality_labels = ["360p", "480p", "720p", "1080p"]
    quality = random.choice(quality_labels)

    def _pick_new_source(exclude=None):
        choices = [url for url in VIDEO_CHUNK_SOURCES if url != exclude]
        return random.choice(choices or VIDEO_CHUNK_SOURCES)

    while time.time() < end_time:
        # Occasional seek (10% chance)
        if random.random() < 0.10:
            seek_offset = random.randint(0, 50 * 1024 * 1024)
            offset = seek_offset
            if verbose:
                print(f"  [video] seek to {offset//1024//1024}MB")
            # Seek causes a burst of chunks
            for _ in range(random.randint(3, 6)):
                if time.time() >= end_time:
                    break
                end_byte = offset + chunk_size - 1
                resp = _fetch(chunk_source, timeout=15, verbose=verbose, tag="chunk",
                              headers={"Range": f"bytes={offset}-{end_byte}"})
                if resp is not None and resp.status_code == 416:
                    chunk_source = _pick_new_source(exclude=chunk_source)
                    offset = 0
                    break
                if resp is not None and resp.status_code == 200 and len(resp.content) > (chunk_size * 2):
                    # Some endpoints ignore Range and return the full object.
                    chunk_source = _pick_new_source(exclude=chunk_source)
                    offset = 0
                    break
                offset += chunk_size
                _sleep(random.uniform(0.05, 0.3), deadline)
            continue

        # Occasional quality switch (5% chance)
        if random.random() < 0.05:
            quality = random.choice(quality_labels)
            chunk_size = {"360p": 150, "480p": 300, "720p": 600, "1080p": 1200}[quality] * 1024
            if verbose:
                print(f"  [video] quality switch -> {quality} (chunk={chunk_size//1024}KB)")
            _sleep(random.uniform(0.5, 2.0), deadline)

        # Normal chunk fetch
        end_byte = offset + chunk_size - 1
        resp = _fetch(chunk_source, timeout=15, verbose=verbose, tag="chunk",
                      headers={"Range": f"bytes={offset}-{end_byte}"})
        if resp is not None and resp.status_code == 416:
            chunk_source = _pick_new_source(exclude=chunk_source)
            offset = 0
            _sleep(random.uniform(0.2, 0.8), deadline)
            continue
        if resp is not None and resp.status_code == 200 and len(resp.content) > (chunk_size * 2):
            chunk_source = _pick_new_source(exclude=chunk_source)
            offset = 0
            _sleep(random.uniform(0.2, 0.8), deadline)
            continue
        offset += chunk_size

        # Inter-chunk delay: 2-4s (buffer is filling, video plays at real speed)
        chunk_interval = random.uniform(2.0, 4.5)
        _sleep(chunk_interval, deadline)
        _record(pause=chunk_interval)

    if verbose:
        print(f"[video] session ended")


# ---------------------------------------------------------------------------
# Behavior: audio streaming
# ---------------------------------------------------------------------------

def simulate_audio(duration, deadline, verbose=False):
    """
    Spotify/SoundCloud-style audio session.

    Pattern:
      1. Load the audio app page
      2. Smaller chunks (20-80KB) fetched every 3-8s
      3. Track changes: pause, fetch new track metadata, resume chunks
      4. Occasional seeks/skips
    """
    if verbose:
        print(f"[audio] Starting audio session ({duration:.0f}s)")

    page = random.choice(SITES_AUDIO)
    _fetch(page, verbose=verbose, tag="audio-page")
    _sleep(random.uniform(0.3, 1.5), deadline)

    chunk_source = random.choice(AUDIO_CHUNK_SOURCES)
    chunk_size = random.randint(20, 80) * 1024  # 20-80KB per audio chunk
    offset = 0
    end_time = min(time.time() + duration, deadline)
    track_duration = random.uniform(120, 300)  # 2-5 min track
    track_elapsed = 0

    while time.time() < end_time:
        # Track change
        if track_elapsed >= track_duration or random.random() < 0.05:
            if verbose:
                print(f"  [audio] track change")
            _sleep(random.uniform(0.2, 1.0), deadline)
            _fetch(random.choice(AUDIO_CHUNK_SOURCES), timeout=8,
                   verbose=verbose, tag="track-meta")
            chunk_source = random.choice(AUDIO_CHUNK_SOURCES)
            chunk_size = random.randint(20, 80) * 1024
            offset = 0
            track_elapsed = 0
            track_duration = random.uniform(120, 300)
            _sleep(random.uniform(0.1, 0.5), deadline)
            continue

        # Fetch audio chunk
        end_byte = offset + chunk_size - 1
        _fetch(chunk_source, timeout=10, verbose=verbose, tag="audio-chunk",
               headers={"Range": f"bytes={offset}-{end_byte}"})
        offset += chunk_size

        interval = random.uniform(3.0, 8.0)
        track_elapsed += interval
        _sleep(interval, deadline)
        _record(pause=interval)


# ---------------------------------------------------------------------------
# Behavior: social media infinite scroll
# ---------------------------------------------------------------------------

def simulate_social_scroll(duration, deadline, verbose=False):
    """
    Reddit/social media infinite scroll.

    Pattern:
      1. Load subreddit page (large HTML)
      2. Every 8-20s (reading posts), fire a JSON API call for next page
      3. Occasional post open: fetch a page + comments
      4. Occasional upvote/action: tiny POST-like request (simulated as GET)
    """
    if verbose:
        print(f"[social] Starting social scroll ({duration:.0f}s)")

    subreddit = random.choice(SITES_SOCIAL)
    _fetch(subreddit, verbose=verbose, tag="reddit-page")
    _sleep(random.uniform(1.0, 3.0), deadline)

    end_time = min(time.time() + duration, deadline)
    after_token = None
    scroll_count = 0

    while time.time() < end_time:
        # Scroll → fetch next page of posts
        api_url = random.choice(REDDIT_API)
        if after_token:
            api_url += f"&after={after_token}"
        resp = _fetch(api_url, timeout=10, verbose=verbose, tag="scroll",
                      headers={"Accept": "application/json"})
        scroll_count += 1

        # Reading time (variable — some posts are long)
        read_time = _lognormal(12, 1.5)
        _sleep(read_time, deadline)
        _record(pause=read_time)

        # Occasionally open a post (30%)
        if random.random() < 0.30:
            post_url = random.choice(SITES_REFERENCE + SITES_NEWS)
            if verbose:
                print(f"  [social] opening post -> {post_url[:60]}")
            _page_burst(post_url, random.randint(3, 8), deadline, verbose=verbose)
            _sleep(_lognormal(20, 1.2), deadline)

        # Occasionally fetch media in post (20%)
        if random.random() < 0.20:
            media = random.choice(RESOURCE_POOL[15:])
            _fetch(media, verbose=verbose, tag="post-media")


# ---------------------------------------------------------------------------
# Behavior: file download
# ---------------------------------------------------------------------------

def simulate_download(deadline, verbose=False):
    """
    Simulate a file download: sustained large transfer.
    Uses Range requests to simulate chunked downloading.
    """
    sources = [
        "https://pypi.org/simple/torch/",
        "https://pypi.org/simple/tensorflow/",
        "https://pypi.org/simple/scipy/",
        "http://deb.debian.org/debian/dists/stable/main/binary-amd64/Packages.gz",
        "https://en.wikipedia.org/wiki/Linux",
    ]
    url = random.choice(sources)
    if verbose:
        print(f"[download] Fetching {url[:60]}")

    chunk = 512 * 1024  # 512KB chunks
    offset = 0
    for _ in range(random.randint(4, 12)):
        if time.time() >= deadline:
            break
        _fetch(url, timeout=20, verbose=verbose, tag="dl-chunk",
               headers={"Range": f"bytes={offset}-{offset+chunk-1}"})
        offset += chunk
        _sleep(random.uniform(0.05, 0.3), deadline)


# ---------------------------------------------------------------------------
# Behavior: email checking
# ---------------------------------------------------------------------------

def simulate_email(deadline, verbose=False):
    """Simulate email app polling: small, periodic requests."""
    if verbose:
        print("[email] Checking email")
    for url in [
        "https://mail.google.com",
        "https://api.github.com/notifications",
        "https://pypi.org/pypi/pip/json",  # proxy for a small API call
    ]:
        if time.time() >= deadline:
            break
        _fetch(url, verbose=verbose, tag="email")
        _sleep(random.uniform(0.5, 2.0), deadline)


# ---------------------------------------------------------------------------
# Behavior: live/gaming site polling
# ---------------------------------------------------------------------------

def simulate_live_polling(duration, deadline, verbose=False):
    """
    Twitch-style live chat polling: very frequent small requests.
    Gives rapid bursts of tiny payloads — another distinct benign pattern.
    """
    if verbose:
        print(f"[live] Starting live polling ({duration:.0f}s)")

    poll_urls = [
        "https://api.github.com/repos/torvalds/linux",
        "https://api.github.com/repos/python/cpython",
        "https://pypi.org/pypi/pip/json",
        "https://lobste.rs/newest.json",
        "https://news.ycombinator.com/rss",
    ]

    end_time = min(time.time() + duration, deadline)
    while time.time() < end_time:
        _fetch(random.choice(poll_urls), timeout=5, verbose=verbose, tag="poll")
        _sleep(random.uniform(1.0, 4.0), deadline)


# ---------------------------------------------------------------------------
# Behavior: search query
# ---------------------------------------------------------------------------

def simulate_search(deadline, verbose=False):
    """Simulate a web search: fetch results page + click a few results."""
    queries = [
        "https://duckduckgo.com/?q=python+machine+learning",
        "https://duckduckgo.com/?q=network+traffic+analysis",
        "https://duckduckgo.com/?q=linux+kernel+development",
        "https://duckduckgo.com/?q=covert+channel+detection",
        "https://duckduckgo.com/?q=pytorch+tutorial",
        "https://duckduckgo.com/?q=flask+web+development",
    ]
    if verbose:
        print("[search] Running search query")
    _fetch(random.choice(queries), verbose=verbose, tag="search")
    _sleep(random.uniform(1.0, 4.0), deadline)

    # Click 1-3 results
    for _ in range(random.randint(1, 3)):
        if time.time() >= deadline:
            break
        result = random.choice(SITES_REFERENCE + SITES_CODE + SITES_NEWS)
        _page_burst(result, random.randint(4, 12), deadline, verbose=verbose)
        _sleep(_lognormal(15, 1.3), deadline)


# ---------------------------------------------------------------------------
# Background OS traffic thread
# ---------------------------------------------------------------------------

def _background_loop(stop_event, verbose=False):
    """
    Daemon thread: simulates OS/app background traffic.
    - Package manager update checks (apt, pip)
    - DNS-over-HTTPS resolver pings
    - Application telemetry / update checks
    - RSS feed polling
    """
    while not stop_event.is_set():
        interval = random.uniform(30, 90)
        stop_event.wait(timeout=interval)
        if stop_event.is_set():
            break
        url = random.choice(BACKGROUND_URLS)
        if verbose:
            print(f"[bg] {url[:60]}")
        _fetch(url, timeout=12, verbose=verbose, tag="bg")


# ---------------------------------------------------------------------------
# Stats reporter thread
# ---------------------------------------------------------------------------

def _stats_loop(stop_event, interval=60):
    last = time.time()
    last_req = 0
    last_bytes = 0
    while not stop_event.is_set():
        stop_event.wait(timeout=5)
        now = time.time()
        if now - last >= interval:
            with _lock:
                req = _stats["requests"]
                byt = _stats["bytes"]
                pauses = list(_stats["pauses"])
                errors = _stats["errors"]
            elapsed = now - _start_time
            avg_p = sum(pauses) / len(pauses) if pauses else 0
            print(
                f"[stats +{elapsed:.0f}s] "
                f"reqs={req} (+{req-last_req}) | "
                f"data={byt//1024//1024}MB | "
                f"avg_pause={avg_p:.1f}s | "
                f"errors={errors}"
            )
            last = now
            last_req = req
            last_bytes = byt


# ---------------------------------------------------------------------------
# Single browser tab session
# ---------------------------------------------------------------------------

# Behavior weights: (name, weight, min_duration, max_duration)
BEHAVIORS = [
    ("browse",   35, 30,  180),
    ("video",    20, 120, 600),
    ("audio",    15, 120, 480),
    ("social",   15, 60,  300),
    ("search",    5, 20,   60),
    ("download",  4, 10,   60),
    ("email",     3, 10,   30),
    ("live",      3, 30,  120),
]

BEHAVIOR_NAMES  = [b[0] for b in BEHAVIORS]
BEHAVIOR_WEIGHTS = [b[1] for b in BEHAVIORS]
BEHAVIOR_DURS   = {b[0]: (b[2], b[3]) for b in BEHAVIORS}


def _tab_session(tab_id, duration, verbose=False):
    """
    One browser tab: repeatedly picks a behavior, runs it, pauses, repeats.
    """
    deadline = time.time() + duration
    tag = f"tab{tab_id}"

    while time.time() < deadline:
        behavior = random.choices(BEHAVIOR_NAMES, weights=BEHAVIOR_WEIGHTS, k=1)[0]
        min_d, max_d = BEHAVIOR_DURS[behavior]
        behav_dur = random.uniform(min_d, min(max_d, deadline - time.time()))

        if verbose:
            print(f"\n[{tag}] --- {behavior} ({behav_dur:.0f}s) ---")

        try:
            if behavior == "browse":
                site = random.choice(ALL_SITES)
                _page_burst(site, random.randint(8, 28), deadline, verbose=verbose)
                read = _lognormal(15, 1.4)
                _record(pause=read)
                _sleep(read, deadline)

                # 60% chance: click a link
                if random.random() < 0.60:
                    subsite = random.choice(ALL_SITES + SITES_REFERENCE)
                    _page_burst(subsite, random.randint(4, 15), deadline, verbose=verbose)
                    _sleep(_lognormal(10, 1.2), deadline)

                # 30% chance: scroll more
                if random.random() < 0.30:
                    extra = random.choice(RESOURCE_POOL)
                    _fetch(extra, verbose=verbose, tag="scroll")
                    _sleep(_lognormal(5, 0.8), deadline)

                # Every 4-7 pages: long distraction pause
                if random.random() < 0.20:
                    pause = random.uniform(30, 180)
                    if verbose:
                        print(f"[{tag}] distraction pause {pause:.0f}s")
                    _record(pause=pause)
                    _sleep(pause, deadline)

            elif behavior == "video":
                simulate_video(behav_dur, deadline, verbose=verbose)

            elif behavior == "audio":
                simulate_audio(behav_dur, deadline, verbose=verbose)

            elif behavior == "social":
                simulate_social_scroll(behav_dur, deadline, verbose=verbose)

            elif behavior == "search":
                simulate_search(deadline, verbose=verbose)

            elif behavior == "download":
                simulate_download(deadline, verbose=verbose)

            elif behavior == "email":
                simulate_email(deadline, verbose=verbose)

            elif behavior == "live":
                simulate_live_polling(behav_dur, deadline, verbose=verbose)

        except Exception as e:
            _record(error=True)
            if verbose:
                print(f"[{tag}] behavior error: {e}")

        # Between-behavior pause (switching tabs/tasks)
        between = _lognormal(5, 1.1)
        _record(pause=between)
        _sleep(between, deadline)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Realistic benign traffic generator for HumanEntropy.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--duration", type=int, default=3600,
                        help="Total run time in seconds")
    parser.add_argument("--tabs", type=int, default=3,
                        help="Number of concurrent browser tabs (threads)")
    parser.add_argument("--verbose", action="store_true",
                        help="Print detailed activity")
    args = parser.parse_args()

    global _start_time
    _start_time = time.time()

    print(f"[main] Starting — duration={args.duration}s  tabs={args.tabs}")
    print(f"[main] {len(ALL_SITES)} sites  {len(RESOURCE_POOL)} resources  "
          f"{len(BACKGROUND_URLS)} bg URLs")
    print(f"[main] Behaviors: {', '.join(BEHAVIOR_NAMES)}")

    stop_event = threading.Event()

    # Background OS traffic
    threading.Thread(target=_background_loop, args=(stop_event, args.verbose),
                     daemon=True).start()

    # Stats reporter
    threading.Thread(target=_stats_loop, args=(stop_event, 60),
                     daemon=True).start()

    # Browser tabs (concurrent)
    tab_threads = []
    for i in range(args.tabs):
        t = threading.Thread(target=_tab_session,
                             args=(i + 1, args.duration, args.verbose),
                             daemon=True)
        tab_threads.append(t)
        t.start()
        time.sleep(random.uniform(0.5, 3.0))  # stagger tab starts

    try:
        for t in tab_threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[main] interrupted")
    finally:
        stop_event.set()

    elapsed = time.time() - _start_time
    with _lock:
        pauses = _stats["pauses"]
        avg_p = sum(pauses) / len(pauses) if pauses else 0
        print(
            f"\n[main] DONE — {elapsed:.0f}s | "
            f"requests={_stats['requests']} | "
            f"data={_stats['bytes']//1024//1024}MB | "
            f"avg_pause={avg_p:.1f}s | "
            f"errors={_stats['errors']}"
        )


if __name__ == "__main__":
    main()

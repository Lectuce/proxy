'''
Function:
    Local HTTP Proxy Pool Server powered by freeproxy (compatible with proxy_pool /get/ API)
Author:
    Zhenchao Jin / integration script
'''
from __future__ import annotations

import os
import sys
import json
import time
import queue
import logging
import argparse
import threading
from pathlib import Path
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Iterable, Optional

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_SOURCES = [
    "KuaidailiProxiedSession",
    "QiyunipProxiedSession",
    "IP89ProxiedSession",
    "KxdailiProxiedSession",
    "JiliuipProxiedSession",
    "ProxiflyProxiedSession",
    "FreeproxylistProxiedSession",
    "ProxyScrapeProxiedSession",
    "SCDNProxiedSession",
]
PREFERRED_COUNTRY_ORDER = {"CN": 0, "HK": 1, "TW": 2, "MO": 3, "SG": 4, "JP": 5, "KR": 6}
DEFAULT_TEST_URL = "https://nn.lianjia.com/ershoufang/qingxiuqu/"
BLOCKED_URL_MARKERS = ("hip.lianjia.com", "clogin.lianjia.com", "forbidden", "captcha", "verify", "/login")
BLOCKED_BODY_MARKERS = ("访问异常", "hip.lianjia.com/forbidden", "人机验证")
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
}
ALLOWED_HTTP_SCHEMES = {"http", "https"}

logger = logging.getLogger("freeproxy.pool_server")


@dataclass(frozen=True)
class PoolProxy:
    proxy: str
    scheme: str
    country: str = ""
    anonymity: str = ""
    source: str = ""
    latency_ms: int = 0


def normalize_proxy_entry(
    protocol: str,
    ip: str,
    port: str | int,
    country: str = "",
    anonymity: str = "",
    source: str = "",
) -> list[PoolProxy]:
    """Convert raw protocol/ip/port fields into HTTP/HTTPS PoolProxy entries."""
    ip = str(ip or "").strip()
    port_str = str(port or "").strip()
    if not ip or not port_str:
        return []
    try:
        port_num = int(float(port_str))
    except (TypeError, ValueError):
        return []
    if not (1 <= port_num <= 65535):
        return []

    raw_protos = [p.strip().lower() for p in str(protocol or "").split(",") if p.strip()]
    results: list[PoolProxy] = []
    # An HTTP proxy supports HTTPS targets via CONNECT; prefer emitting http:// when both appear.
    chosen_schemes: list[str] = []
    if "http" in raw_protos:
        chosen_schemes.append("http")
    elif "https" in raw_protos:
        chosen_schemes.append("https")

    for scheme in chosen_schemes:
        if scheme not in ALLOWED_HTTP_SCHEMES:
            continue
        url = f"{scheme}://{ip}:{port_num}"
        parsed = urlparse(url)
        if parsed.scheme in ALLOWED_HTTP_SCHEMES and parsed.hostname and parsed.port:
            results.append(
                PoolProxy(
                    proxy=url,
                    scheme=scheme,
                    country=str(country or "").strip().upper(),
                    anonymity=str(anonymity or "").strip().lower(),
                    source=source,
                )
            )
    return results


def load_proxies_from_json(
    json_path: Path,
    countries: set[str] | None = None,
    anonymities: set[str] | None = None,
) -> list[PoolProxy]:
    """Load HTTP/HTTPS proxies from freeproxy's proxies.json or free_proxies.json."""
    if not json_path.exists():
        return []
    try:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception as err:
        logger.warning("Failed to read %s: %s", json_path, err)
        return []

    entries: list[PoolProxy] = []
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        rows = payload["data"]
        for row in rows:
            if not isinstance(row, dict):
                continue
            entries.extend(
                normalize_proxy_entry(
                    protocol=row.get("protocol", ""),
                    ip=row.get("ip", ""),
                    port=row.get("port", ""),
                    country=row.get("country", ""),
                    anonymity=row.get("anonymity", ""),
                    source="proxies.json",
                )
            )
    elif isinstance(payload, dict):
        for src_name, items in payload.items():
            if not isinstance(items, list):
                continue
            for row in items:
                if not isinstance(row, dict):
                    continue
                entries.extend(
                    normalize_proxy_entry(
                        protocol=row.get("protocol", ""),
                        ip=row.get("ip", ""),
                        port=row.get("port", ""),
                        country=row.get("country_code", row.get("country", "")),
                        anonymity=row.get("anonymity", ""),
                        source=src_name,
                    )
                )

    return filter_pool_proxies(entries, countries=countries, anonymities=anonymities)


def filter_pool_proxies(
    entries: Iterable[PoolProxy],
    countries: set[str] | None = None,
    anonymities: set[str] | None = None,
) -> list[PoolProxy]:
    """Filter and deduplicate PoolProxy entries."""
    seen: set[str] = set()
    filtered: list[PoolProxy] = []
    for item in entries:
        if item.proxy in seen:
            continue
        if countries and item.country not in countries:
            continue
        if anonymities and item.anonymity not in anonymities:
            continue
        seen.add(item.proxy)
        filtered.append(item)
    return filtered


def scrape_live_proxies(
    sources: list[str],
    max_pages: int = 1,
    countries: set[str] | None = None,
    anonymities: set[str] | None = None,
) -> list[PoolProxy]:
    """Scrape fresh HTTP/HTTPS proxies using freeproxy sources."""
    try:
        from freeproxy.modules import BuildProxiedSession, ProxyInfo
    except Exception as err:
        logger.warning("Live freeproxy modules unavailable (%s); skipping live scrape", err)
        return []

    filter_rule: dict = {"protocol": ["http", "https"]}
    if countries:
        filter_rule["country_code"] = sorted(countries)
    if anonymities:
        filter_rule["anonymity"] = sorted(anonymities)

    collected: list[PoolProxy] = []
    for src in sources:
        try:
            sess = BuildProxiedSession(
                {
                    "type": src,
                    "max_pages": max_pages,
                    "disable_print": True,
                    "filter_rule": filter_rule,
                }
            )
            proxies: list[ProxyInfo] = sess.refreshproxies()
            for p in proxies:
                collected.extend(
                    normalize_proxy_entry(
                        protocol=p.protocol,
                        ip=p.ip,
                        port=p.port,
                        country=p.country_code,
                        anonymity=p.anonymity or "",
                        source=src,
                    )
                )
            logger.info("Scraped %d HTTP/HTTPS proxies from %s", len(proxies), src)
        except Exception as err:
            logger.warning("Scrape failed for %s: %s", src, err)

    return filter_pool_proxies(collected, countries=countries, anonymities=anonymities)


def default_must_contain(test_url: str) -> str:
    lower = (test_url or "").lower()
    if "lianjia.com/ershoufang" in lower:
        return "sellListContent"
    return ""


def verify_proxy(
    item: PoolProxy,
    test_url: str,
    timeout: float = 5.0,
    must_contain: str = "",
) -> Optional[PoolProxy]:
    """Verify that a proxy can reach test_url without hitting anti-bot blocks."""
    start = time.monotonic()
    try:
        resp = requests.get(
            test_url,
            proxies={"http": item.proxy, "https": item.proxy},
            headers=DEFAULT_HEADERS,
            timeout=timeout,
            allow_redirects=True,
        )
        if resp.status_code >= 400:
            return None
        final_url = (resp.url or "").lower()
        if any(marker in final_url for marker in BLOCKED_URL_MARKERS):
            return None
        body = resp.text or ""
        lower_body = body.lower()
        if any(marker in lower_body or marker in body for marker in BLOCKED_BODY_MARKERS):
            return None
        if must_contain and must_contain not in body:
            return None
        latency_ms = int((time.monotonic() - start) * 1000)
        return PoolProxy(
            proxy=item.proxy,
            scheme=item.scheme,
            country=item.country,
            anonymity=item.anonymity,
            source=item.source,
            latency_ms=latency_ms,
        )
    except Exception:
        return None


class ProxyPoolManager:
    """Thread-safe proxy pool that pre-verifies candidates in the background."""

    def __init__(
        self,
        mode: str = "hybrid",
        sources: list[str] | None = None,
        proxies_json: Path | None = None,
        max_pages: int = 1,
        countries: set[str] | None = None,
        anonymities: set[str] | None = None,
        test_url: str = DEFAULT_TEST_URL,
        verify_timeout: float = 5.0,
        verify_workers: int = 50,
        min_pool: int = 10,
        refresh_interval: float = 300.0,
        no_verify: bool = False,
        must_contain: str | None = None,
        verify_fn=None,
    ):
        self.mode = mode
        self.sources = sources or list(DEFAULT_SOURCES)
        self.proxies_json = proxies_json or (REPO_ROOT / "proxies.json")
        self.max_pages = max_pages
        self.countries = {c.upper() for c in countries} if countries else None
        self.anonymities = {a.lower() for a in anonymities} if anonymities else None
        self.test_url = test_url
        self.verify_timeout = verify_timeout
        self.verify_workers = verify_workers
        self.min_pool = min_pool
        self.refresh_interval = refresh_interval
        self.no_verify = no_verify
        self.must_contain = default_must_contain(test_url) if must_contain is None else must_contain
        self.verify_fn = verify_fn or (
            lambda item, url, timeout: verify_proxy(item, url, timeout, must_contain=self.must_contain)
        )

        self._lock = threading.Lock()
        self._ready_cond = threading.Condition(self._lock)
        self._ready: list[PoolProxy] = []
        self._candidates: queue.Queue[PoolProxy] = queue.Queue()
        self._known: set[str] = set()
        self._bad_until: dict[str, float] = {}
        self._checked_count: int = 0
        self._stop_event = threading.Event()
        self._last_refresh_at: float = 0.0
        self._worker_thread: threading.Thread | None = None
        self._refresh_thread: threading.Thread | None = None

    def start(self) -> None:
        self.load_initial_candidates()
        self._worker_thread = threading.Thread(target=self._verify_loop, daemon=True)
        self._worker_thread.start()
        if self.mode in {"live", "hybrid"}:
            self._refresh_thread = threading.Thread(target=self._refresh_loop, daemon=True)
            self._refresh_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._ready_cond:
            self._ready_cond.notify_all()

    def load_initial_candidates(self) -> int:
        entries: list[PoolProxy] = []
        if self.mode in {"file", "hybrid"}:
            entries.extend(
                load_proxies_from_json(
                    self.proxies_json,
                    countries=self.countries,
                    anonymities=self.anonymities,
                )
            )
        if self.mode == "live":
            entries.extend(
                scrape_live_proxies(
                    self.sources,
                    max_pages=self.max_pages,
                    countries=self.countries,
                    anonymities=self.anonymities,
                )
            )
        added = self._enqueue_candidates(entries)
        logger.info("Loaded %d initial candidate proxies (mode=%s)", added, self.mode)
        return added

    def _enqueue_candidates(self, entries: Iterable[PoolProxy]) -> int:
        now = time.monotonic()
        prioritized = sorted(
            entries,
            key=lambda p: (PREFERRED_COUNTRY_ORDER.get(p.country, 99), 0 if p.source != "proxies.json" else 1),
        )
        added = 0
        with self._lock:
            for item in prioritized:
                if item.proxy in self._known:
                    continue
                if self._bad_until.get(item.proxy, 0.0) > now:
                    continue
                self._known.add(item.proxy)
                self._candidates.put(item)
                added += 1
        return added

    def _refresh_loop(self) -> None:
        while not self._stop_event.is_set():
            now = time.monotonic()
            need_refresh = (now - self._last_refresh_at) >= self.refresh_interval
            with self._lock:
                low_pool = len(self._ready) < self.min_pool and self._candidates.qsize() < self.min_pool
            if need_refresh or low_pool:
                self._last_refresh_at = now
                entries = scrape_live_proxies(
                    self.sources,
                    max_pages=self.max_pages,
                    countries=self.countries,
                    anonymities=self.anonymities,
                )
                if not entries and self.mode == "hybrid":
                    entries = load_proxies_from_json(
                        self.proxies_json,
                        countries=self.countries,
                        anonymities=self.anonymities,
                    )
                self._enqueue_candidates(entries)
            self._stop_event.wait(5.0)

    def _verify_loop(self) -> None:
        in_flight: dict[Future, PoolProxy] = {}
        with ThreadPoolExecutor(max_workers=self.verify_workers) as executor:
            while not self._stop_event.is_set():
                with self._lock:
                    ready_count = len(self._ready)
                max_target = max(self.min_pool * 3, 30)

                while len(in_flight) < self.verify_workers and (ready_count + len(in_flight)) < max_target * 2:
                    if ready_count >= max_target:
                        break
                    try:
                        item = self._candidates.get_nowait()
                    except queue.Empty:
                        break
                    if self.no_verify:
                        with self._ready_cond:
                            self._ready.append(item)
                            ready_count = len(self._ready)
                            self._ready_cond.notify_all()
                        continue
                    fut = executor.submit(self.verify_fn, item, self.test_url, self.verify_timeout)
                    in_flight[fut] = item

                if not in_flight:
                    self._stop_event.wait(0.5)
                    continue

                done, _ = wait(in_flight.keys(), timeout=0.5, return_when=FIRST_COMPLETED)
                for fut in done:
                    orig = in_flight.pop(fut)
                    try:
                        verified = fut.result()
                    except Exception:
                        verified = None
                    with self._ready_cond:
                        self._checked_count += 1
                        checked = self._checked_count
                        if verified is not None:
                            self._ready.append(verified)
                            self._ready.sort(key=lambda x: x.latency_ms)
                            ready_now = len(self._ready)
                            self._ready_cond.notify_all()
                            logger.info(
                                "Verified proxy ready: %s (%dms, country=%s, ready=%d)",
                                verified.proxy,
                                verified.latency_ms,
                                verified.country or "-",
                                ready_now,
                            )
                        else:
                            self._known.discard(orig.proxy)
                            self._bad_until[orig.proxy] = time.monotonic() + 600.0
                            ready_now = len(self._ready)
                        if checked % 100 == 0:
                            logger.info(
                                "Verify progress: checked=%d ready=%d remaining_candidates=%d",
                                checked,
                                ready_now,
                                self._candidates.qsize(),
                            )

    def get_proxy(
        self,
        proxy_type: str = "https",
        country: str = "",
        wait_timeout: float = 3.0,
    ) -> Optional[PoolProxy]:
        want_type = (proxy_type or "https").strip().lower()
        want_country = (country or "").strip().upper()
        deadline = time.monotonic() + max(0.0, wait_timeout)

        with self._ready_cond:
            while True:
                idx = self._find_matching_index(want_type, want_country)
                if idx is not None:
                    item = self._ready.pop(idx)
                    self._known.discard(item.proxy)
                    return item
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop_event.is_set():
                    return None
                self._ready_cond.wait(timeout=remaining)

    def _find_matching_index(self, want_type: str, want_country: str) -> Optional[int]:
        for i, item in enumerate(self._ready):
            if want_country and item.country != want_country:
                continue
            if want_type == "http" and item.scheme != "http":
                continue
            if want_type in {"https", "any", ""}:
                if item.scheme not in ALLOWED_HTTP_SCHEMES:
                    continue
            return i
        return None

    def delete_proxy(self, proxy_url: str) -> bool:
        target = (proxy_url or "").strip()
        if not target:
            return False
        with self._lock:
            before = len(self._ready)
            self._ready = [p for p in self._ready if p.proxy != target]
            self._known.discard(target)
            self._bad_until[target] = time.monotonic() + 1800.0
            return len(self._ready) < before

    def status(self) -> dict:
        with self._lock:
            return {
                "mode": self.mode,
                "ready_count": len(self._ready),
                "candidate_count": self._candidates.qsize(),
                "checked_count": self._checked_count,
                "bad_cached_count": len(self._bad_until),
                "test_url": self.test_url,
                "no_verify": self.no_verify,
            }

    def list_ready(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "proxy": p.proxy,
                    "scheme": p.scheme,
                    "country": p.country,
                    "anonymity": p.anonymity,
                    "source": p.source,
                    "latency_ms": p.latency_ms,
                }
                for p in self._ready
            ]


def make_handler(pool: ProxyPoolManager, wait_timeout: float = 3.0):
    class ProxyPoolHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            logger.info("%s - %s", self.address_string(), format % args)

        def _send_json(self, status_code: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path == "/get":
                proxy_type = qs.get("type", ["https"])[0]
                country = qs.get("country", [""])[0]
                item = pool.get_proxy(
                    proxy_type=proxy_type,
                    country=country,
                    wait_timeout=wait_timeout,
                )
                if item is None:
                    self._send_json(503, {"error": "no available proxy"})
                    return
                self._send_json(200, {"proxy": item.proxy})
                return

            if path == "/all":
                items = pool.list_ready()
                self._send_json(200, {"count": len(items), "proxies": items})
                return

            if path in {"/status", "/health"}:
                self._send_json(200, pool.status())
                return

            if path == "/delete":
                target = qs.get("proxy", [""])[0]
                removed = pool.delete_proxy(target)
                self._send_json(200, {"deleted": removed, "proxy": target})
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)
            if path == "/delete":
                target = qs.get("proxy", [""])[0]
                removed = pool.delete_proxy(target)
                self._send_json(200, {"deleted": removed, "proxy": target})
                return
            self._send_json(404, {"error": "not found"})

    return ProxyPoolHandler


def create_server(
    host: str,
    port: int,
    pool: ProxyPoolManager,
    wait_timeout: float = 3.0,
) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(pool, wait_timeout=wait_timeout))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a local HTTP proxy pool server backed by freeproxy."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5010, help="Bind port (default: 5010)")
    parser.add_argument(
        "--mode",
        choices=["hybrid", "live", "file"],
        default="hybrid",
        help="Proxy loading mode (default: hybrid)",
    )
    parser.add_argument(
        "--proxies-json",
        default=str(REPO_ROOT / "proxies.json"),
        help="Path to proxies.json for file/hybrid mode",
    )
    parser.add_argument(
        "--sources",
        default=",".join(DEFAULT_SOURCES),
        help="Comma-separated freeproxy source classes for live/hybrid mode",
    )
    parser.add_argument("--max-pages", type=int, default=1, help="Pages to scrape per source")
    parser.add_argument(
        "--country",
        default="",
        help="Optional comma-separated country codes filter (e.g. CN,US)",
    )
    parser.add_argument(
        "--anonymity",
        default="",
        help="Optional comma-separated anonymity filter (e.g. elite)",
    )
    parser.add_argument(
        "--test-url",
        default=DEFAULT_TEST_URL,
        help=f"Target URL used to verify proxies (default: {DEFAULT_TEST_URL})",
    )
    parser.add_argument(
        "--must-contain",
        default=None,
        help="Optional substring required in verification response body",
    )
    parser.add_argument(
        "--verify-timeout",
        type=float,
        default=5.0,
        help="Per-proxy verification timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--verify-workers",
        type=int,
        default=50,
        help="Concurrent verification threads (default: 50)",
    )
    parser.add_argument(
        "--min-pool",
        type=int,
        default=10,
        help="Minimum ready pool threshold before replenishing (default: 10)",
    )
    parser.add_argument(
        "--refresh-interval",
        type=float,
        default=300.0,
        help="Seconds between live proxy source refreshes (default: 300)",
    )
    parser.add_argument(
        "--wait-timeout",
        type=float,
        default=3.0,
        help="Max seconds /get/ waits when pool is warming up (default: 3.0)",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip HTTP connectivity verification (for offline/local testing)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = parse_args(argv)
    countries = {c.strip().upper() for c in args.country.split(",") if c.strip()} or None
    anonymities = {a.strip().lower() for a in args.anonymity.split(",") if a.strip()} or None
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]

    pool = ProxyPoolManager(
        mode=args.mode,
        sources=sources,
        proxies_json=Path(args.proxies_json),
        max_pages=args.max_pages,
        countries=countries,
        anonymities=anonymities,
        test_url=args.test_url,
        verify_timeout=args.verify_timeout,
        verify_workers=args.verify_workers,
        min_pool=args.min_pool,
        refresh_interval=args.refresh_interval,
        no_verify=args.no_verify,
        must_contain=args.must_contain,
    )
    pool.start()
    server = create_server(args.host, args.port, pool, wait_timeout=args.wait_timeout)
    logger.info("Proxy pool server listening on http://%s:%d/get/?type=https", args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down proxy pool server...")
    finally:
        pool.stop()
        server.server_close()


if __name__ == "__main__":
    main()

"""Cliente HTTP endurecido con ETag/If-Modified-Since, limite de tamano, backoff y SHA-256."""

from __future__ import annotations

import email.utils
import gzip
import json
import os
import time
import urllib.parse
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

from edd_screener import __version__
from edd_screener.text_utils import clean_text, is_http_url, iso_utc, sha256_bytes, sha256_text

DEFAULT_USER_AGENT = f"osint-edd-screener/{__version__} (Enhanced Due Diligence; public OSINT screening)"
SECRET_QUERY_PARAMS = frozenset({"api_key", "apikey", "access_key", "secret", "subscription-key", "subscriptionkey"})


@dataclass
class HttpResponse:
    ok: bool
    status: int = 0
    content: bytes = b""
    url: str = ""
    from_cache: bool = False
    stale: bool = False
    error: str = ""
    fetched_at: str = ""
    content_type: str = ""
    sha256: str = ""
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False


def build_url_redacted(url: str, params: dict[str, Any] | None = None) -> str:
    """Construye URL sin persistir parametros secretos en la clave de cache ni en metadatos."""
    if not params:
        return url
    filtered = {
        k: v for k, v in params.items()
        if str(k).lower() not in SECRET_QUERY_PARAMS and v is not None
    }
    if not filtered:
        return url
    split = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    for k, v in sorted(filtered.items()):
        existing.append((str(k), str(v)))
    query = urllib.parse.urlencode(existing)
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, query, split.fragment))


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_name(f"{path.name}.tmp{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _header_get(headers: Any, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for key, val in headers.items():
        if str(key).lower() == target and val is not None:
            return clean_text(str(val), 240)
    return ""


class HardenedHttpClient:
    """Cliente HTTP con cache condicional (ETag/If-Modified-Since), SHA-256 y fail-closed."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        timeout: float = 20.0,
        retries: int = 2,
        cache_ttl_hours: float = 12.0,
        offline: bool = False,
        contact: str = "",
        user_agent: str | None = None,
        session: Any | None = None,
        max_bytes: int = 96 * 1024 * 1024,
        backoff_base: float = 1.0,
        sleep_func: Callable[[float], None] | None = None,
        monotonic_func: Callable[[], float] | None = None,
        now_func: Callable[[], float] | None = None,
        bypass_cache: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.http_cache_dir = self.cache_dir / "http"
        self.http_cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.cache_ttl_hours = float(cache_ttl_hours)
        self.offline = bool(offline)
        self.max_bytes = int(max_bytes)
        self.backoff_base = float(backoff_base)
        self.bypass_cache = bool(bypass_cache)
        self.sleep_func = sleep_func or time.sleep
        self.monotonic_func = monotonic_func or time.monotonic
        self.now_func = now_func or time.time
        if user_agent:
            self.user_agent = user_agent
        elif contact:
            self.user_agent = f"{DEFAULT_USER_AGENT}; contact: {clean_text(contact, 160)}"
        else:
            self.user_agent = DEFAULT_USER_AGENT
        self.session = session if session is not None else requests.Session()
        try:
            self.session.headers.update({"User-Agent": self.user_agent, "Accept": "*/*"})
        except Exception:
            pass
        self.min_intervals: dict[str, float] = {}
        self._last_request: dict[str, float] = {}

    def close(self) -> None:
        if hasattr(self.session, "close"):
            try:
                self.session.close()
            except Exception:
                pass

    def set_min_interval(self, host_fragment: str, seconds: float) -> None:
        if seconds and seconds > 0:
            self.min_intervals[host_fragment.lower()] = float(seconds)

    def _cache_paths(self, key: str) -> tuple[Path, Path]:
        return self.http_cache_dir / f"{key}.bin.gz", self.http_cache_dir / f"{key}.json"

    def _read_cache(self, key: str) -> dict[str, Any] | None:
        bin_path, meta_path = self._cache_paths(key)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict) or not isinstance(meta.get("fetched_epoch"), (int, float)):
                return None
            content = gzip.decompress(bin_path.read_bytes())
            if not isinstance(content, (bytes, bytearray)):
                return None
            raw = bytes(content)
            expected_sha = str(meta.get("sha256") or "")
            actual_sha = sha256_bytes(raw)
            if expected_sha and actual_sha != expected_sha:
                return None
            meta.setdefault("sha256", actual_sha)
            return {"meta": meta, "content": raw}
        except (OSError, ValueError, TypeError, gzip.BadGzipFile, EOFError, zlib.error):
            return None

    def _write_cache(
        self,
        key: str,
        safe_url_str: str,
        content: bytes,
        content_type: str,
        *,
        etag: str = "",
        last_modified: str = "",
    ) -> tuple[str, str]:
        fetched_epoch = float(self.now_func())
        fetched_at = iso_utc(datetime.fromtimestamp(fetched_epoch, tz=UTC))
        digest = sha256_bytes(content)
        meta = {
            "url": safe_url_str,
            "fetched_epoch": fetched_epoch,
            "fetched_at": fetched_at,
            "status": 200,
            "content_type": clean_text(content_type, 120),
            "size": len(content),
            "sha256": digest,
            "etag": etag,
            "last_modified": last_modified,
        }
        bin_path, meta_path = self._cache_paths(key)
        try:
            self.http_cache_dir.mkdir(parents=True, exist_ok=True)
            tmp_bin = bin_path.with_name(f"{bin_path.name}.tmp{os.getpid()}")
            with gzip.open(tmp_bin, "wb", compresslevel=6) as fh:
                fh.write(content)
            os.replace(tmp_bin, bin_path)
            _atomic_write_text(meta_path, json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass
        return fetched_at, digest

    def _throttle(self, full_url: str) -> None:
        try:
            host = urllib.parse.urlsplit(full_url).netloc.lower()
        except ValueError:
            return
        if not host:
            return
        interval = 0.0
        for fragment, seconds in self.min_intervals.items():
            if fragment and fragment in host:
                interval = max(interval, seconds)
        if interval <= 0:
            return
        now = self.monotonic_func()
        last = self._last_request.get(host)
        if last is not None:
            wait = interval - (now - last)
            if wait > 0:
                self.sleep_func(wait)
        self._last_request[host] = self.monotonic_func()

    @staticmethod
    def _read_limited(resp: Any, max_bytes: int) -> tuple[bytes | None, str]:
        headers = getattr(resp, "headers", None) or {}
        declared = _header_get(headers, "Content-Length")
        if declared.isdigit() and int(declared) > max_bytes:
            return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
        iter_content = getattr(resp, "iter_content", None)
        try:
            if callable(iter_content):
                chunks: list[bytes] = []
                total = 0
                for chunk in iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    raw = chunk.encode("utf-8", errors="replace") if isinstance(chunk, str) else bytes(chunk)
                    total += len(raw)
                    if total > max_bytes:
                        return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
                    chunks.append(raw)
                return b"".join(chunks), ""
            content = getattr(resp, "content", b"") or b""
            raw = content.encode("utf-8", errors="replace") if isinstance(content, str) else bytes(content)
            if len(raw) > max_bytes:
                return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
            return raw, ""
        except Exception as exc:
            return None, f"error leyendo respuesta: {clean_text(str(exc), 200)}"

    @staticmethod
    def _retry_after_seconds(resp: Any) -> float | None:
        headers = getattr(resp, "headers", None) or {}
        raw = _header_get(headers, "Retry-After")
        if not raw:
            return None
        try:
            value = float(raw)
            return max(0.0, min(value, 120.0))
        except ValueError:
            pass
        try:
            dt = email.utils.parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return max(0.0, min((dt - datetime.now(UTC)).total_seconds(), 120.0))

    def request(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        cache_ttl_hours: float | None = None,
        max_bytes: int | None = None,
        source: str = "",
        allow_stale: bool = True,
        bypass_cache: bool | None = None,
        cache_namespace: str = "",
        timeout: float | None = None,
        retries: int | None = None,
        rate_limit_delay: float | None = None,
    ) -> HttpResponse:
        """Ejecuta peticion GET endurecida. Solo admite http/https.

        `timeout` (conexion y lectura) y `retries` sustituyen a los valores del cliente. `rate_limit_delay`
        es la espera tras un primer 429 sin Retry-After; crece en la misma cantidad con cada intento.
        """
        del source
        now = float(self.now_func())
        now_iso = iso_utc(datetime.fromtimestamp(now, tz=UTC))
        if not is_http_url(url):
            return HttpResponse(ok=False, status=0, url=clean_text(url, 300), error="esquema URL no permitido (solo http/https)", fetched_at=now_iso)

        ttl_hours = self.cache_ttl_hours if cache_ttl_hours is None else float(cache_ttl_hours)
        limit = self.max_bytes if max_bytes is None else int(max_bytes)
        cache_url = build_url_redacted(url, params)
        key = sha256_text((cache_namespace + "\n" if cache_namespace else "") + cache_url)
        ttl_seconds = max(0.0, ttl_hours) * 3600.0
        cached = self._read_cache(key)
        skip_fresh = self.bypass_cache if bypass_cache is None else bool(bypass_cache)

        if cached is not None:
            meta = cached["meta"]
            age = now - float(meta.get("fetched_epoch", 0.0))
            fresh = age <= ttl_seconds and not skip_fresh
            if self.offline or fresh:
                return HttpResponse(
                    ok=True,
                    status=200,
                    content=cached["content"],
                    url=cache_url,
                    from_cache=True,
                    stale=(age > ttl_seconds),
                    fetched_at=clean_text(meta.get("fetched_at", ""), 40),
                    content_type=clean_text(meta.get("content_type", ""), 120),
                    sha256=str(meta.get("sha256", "")),
                    etag=str(meta.get("etag", "")),
                    last_modified=str(meta.get("last_modified", "")),
                )

        if self.offline:
            return HttpResponse(
                ok=False,
                status=0,
                url=cache_url,
                error="sin respuesta en cache (modo offline)",
                fetched_at=now_iso,
            )

        req_headers: dict[str, str | bytes] = {"User-Agent": self.user_agent, "Accept": "*/*"}
        if headers:
            for k, v in headers.items():
                req_headers[str(k)] = str(v)
        if cached is not None and not skip_fresh:
            etag = str(cached["meta"].get("etag") or "")
            lm = str(cached["meta"].get("last_modified") or "")
            if etag and "If-None-Match" not in req_headers:
                req_headers["If-None-Match"] = etag
            if lm and "If-Modified-Since" not in req_headers:
                req_headers["If-Modified-Since"] = lm

        full_request_url = url if not params else (
            url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        )
        attempts = (self.retries if retries is None else max(0, int(retries))) + 1
        timeouts = (min(10.0, self.timeout), self.timeout) if timeout is None else (float(timeout), float(timeout))
        last_error = ""
        last_status = 0
        retryable_failure = False

        for attempt in range(attempts):
            self._throttle(cache_url)
            resp = None
            try:
                resp = self.session.get(
                    full_request_url,
                    headers=req_headers,
                    timeout=timeouts,
                    stream=True,
                )
                status = int(getattr(resp, "status_code", 0) or 0)
                resp_headers = getattr(resp, "headers", None) or {}
                ctype = _header_get(resp_headers, "Content-Type")
                if status == 304 and cached is not None:
                    meta = cached["meta"]
                    eff_ctype = ctype or str(meta.get("content_type", ""))
                    eff_etag = _header_get(resp_headers, "ETag") or str(meta.get("etag", ""))
                    eff_lm = _header_get(resp_headers, "Last-Modified") or str(meta.get("last_modified", ""))
                    fetched_at, digest = self._write_cache(
                        key,
                        cache_url,
                        cached["content"],
                        eff_ctype,
                        etag=eff_etag,
                        last_modified=eff_lm,
                    )
                    return HttpResponse(
                        ok=True,
                        status=304,
                        content=cached["content"],
                        url=cache_url,
                        from_cache=True,
                        stale=False,
                        fetched_at=fetched_at,
                        content_type=clean_text(eff_ctype, 120),
                        sha256=digest,
                        etag=eff_etag,
                        last_modified=eff_lm,
                        not_modified=True,
                    )
                if status == 200:
                    content, err = self._read_limited(resp, limit)
                    if content is None:
                        return HttpResponse(ok=False, status=200, url=cache_url, error=err or "respuesta invalida", fetched_at=now_iso)
                    etag = _header_get(resp_headers, "ETag")
                    lm = _header_get(resp_headers, "Last-Modified")
                    try:
                        fetched_at, digest = self._write_cache(key, cache_url, content, ctype, etag=etag, last_modified=lm)
                    except OSError:
                        fetched_at, digest = now_iso, sha256_bytes(content)
                    return HttpResponse(
                        ok=True,
                        status=200,
                        content=content,
                        url=cache_url,
                        fetched_at=fetched_at,
                        content_type=clean_text(ctype, 120),
                        sha256=digest,
                        etag=etag,
                        last_modified=lm,
                    )
                last_status = status
                last_error = f"HTTP {status}"
                if status == 429 or 500 <= status <= 599:
                    retryable_failure = True
                    if attempt < attempts - 1:
                        delay = self._retry_after_seconds(resp)
                        if delay is None and status == 429 and rate_limit_delay is not None:
                            delay = rate_limit_delay * (attempt + 1)
                        if delay is None:
                            delay = self.backoff_base * (2 ** attempt)
                        self.sleep_func(min(max(delay, 0.0), 120.0))
                        continue
                    break
                retryable_failure = False
                break
            except Exception as exc:
                last_error = clean_text(f"{type(exc).__name__}: {exc}", 200)
                retryable_failure = True
                if attempt < attempts - 1:
                    self.sleep_func(min(self.backoff_base * (2 ** attempt), 120.0))
                    continue
                break
            finally:
                if resp is not None and hasattr(resp, "close"):
                    try:
                        resp.close()
                    except Exception:
                        pass

        if cached is not None and allow_stale and (retryable_failure or last_status in (0, 429) or last_status >= 500):
            meta = cached["meta"]
            return HttpResponse(
                ok=True,
                status=last_status or 200,
                content=cached["content"],
                url=cache_url,
                from_cache=True,
                stale=True,
                error=last_error,
                fetched_at=clean_text(meta.get("fetched_at", ""), 40),
                content_type=clean_text(meta.get("content_type", ""), 120),
                sha256=str(meta.get("sha256", "")),
            )
        return HttpResponse(ok=False, status=last_status, url=cache_url, error=last_error or "error de red", fetched_at=now_iso)

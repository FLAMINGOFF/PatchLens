"""HTTP access with a URL-keyed local cache for fetch sources."""

import hashlib
import os
import tempfile
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from patchlens import _core
from patchlens.errors import PatchLensError

_TIMEOUT_S = 60
_USER_AGENT = f"PatchLens/{_core.version()}"


class FetchError(PatchLensError):
    """A network or source failure while acquiring inputs."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=4)


class NotFound(FetchError):
    """The source answered that the requested resource does not exist."""


class CacheMiss(Exception):
    """An offline client was asked for a URL that is not in the cache."""


class Transport(Protocol):
    """Return the body for an HTTP GET or raise FetchError."""

    def get(self, url: str, headers: Mapping[str, str]) -> bytes: ...


class UrllibTransport:
    """Standard library HTTP client that honors the environment's proxy settings."""

    def get(self, url: str, headers: Mapping[str, str]) -> bytes:
        request = urllib.request.Request(
            url, headers={"User-Agent": _USER_AGENT, **headers}
        )
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT_S) as response:
                body: bytes = response.read()
                return body
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise NotFound(f"Not found: {url}") from error
            raise FetchError(f"HTTP {error.code} from {url}") from error
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise FetchError(f"Could not reach {url}: {error}") from error


class OfflineTransport:
    """Answer no request, so that a client only serves cached responses."""

    def get(self, url: str, headers: Mapping[str, str]) -> bytes:
        raise CacheMiss(url)


class CachedClient:
    """Fetch URLs once and serve repeated requests from the local cache."""

    def __init__(
        self,
        cache_dir: Path,
        transport: Transport | None = None,
        *,
        refresh: bool = False,
    ) -> None:
        self.root = cache_dir / "fetch" / "http"
        self.transport = transport or UrllibTransport()
        self.refresh = refresh
        self.requests = 0

    def path(self, url: str) -> Path:
        return self.root / hashlib.sha256(url.encode("utf-8")).hexdigest()

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        cache: bool = True,
        sha256: str | None = None,
        sha1: str | None = None,
    ) -> bytes:
        """Return a response body, verifying expected digests before caching it."""
        if cache:
            cached = self.cached(url, sha256=sha256, sha1=sha1)
            if cached is not None:
                return cached
        self.requests += 1
        body = self.transport.get(url, headers or {})
        if not _matches(body, sha256, sha1):
            raise FetchError(
                f"Downloaded file from {url} does not match {sha256 or sha1}"
            )
        if cache:
            _write_atomic(self.path(url), body)
        return body

    def cached(
        self, url: str, *, sha256: str | None = None, sha1: str | None = None
    ) -> bytes | None:
        """Return a cached body without network access, or None on a miss."""
        if self.refresh:
            return None
        path = self.path(url)
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise PatchLensError(
                f"Cannot read fetch cache {path}: {error}", exit_code=2
            ) from error
        return body if _matches(body, sha256, sha1) else None


def _matches(body: bytes, sha256: str | None, sha1: str | None) -> bool:
    if sha256 is not None and hashlib.sha256(body).hexdigest() != sha256.lower():
        return False
    return sha1 is None or hashlib.sha1(body).hexdigest() == sha1.lower()


def _write_atomic(path: Path, body: bytes) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".partial-")
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(body)
            os.replace(temporary, path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
    except OSError as error:
        raise PatchLensError(
            f"Cannot write fetch cache {path}: {error}", exit_code=2
        ) from error

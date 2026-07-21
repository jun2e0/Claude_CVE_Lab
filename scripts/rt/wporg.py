"""WordPress.org plugin/theme API client.

Always resolves the latest STABLE version and downloads that exact version.
Downloads are sequential and rate-limited (see config.DOWNLOAD_DELAY) so we do
not put load on wordpress.org distribution infrastructure.
"""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import time
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

from . import config

API = "https://api.wordpress.org/plugins/info/1.2/"
THEME_API = "https://api.wordpress.org/themes/info/1.2/"


def _get_json(url: str, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": config.USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PluginInfo:
    slug: str
    name: str
    version: str
    author: str
    download_link: str
    tested: str
    requires: str
    requires_php: str
    active_installs: int
    last_updated: str

    @classmethod
    def from_api(cls, d: dict) -> "PluginInfo":
        # author may contain HTML anchor; keep raw but trimmed
        author = d.get("author", "") or ""
        return cls(
            slug=d.get("slug", ""),
            name=d.get("name", ""),
            version=d.get("version", ""),
            author=author,
            download_link=d.get("download_link", ""),
            tested=d.get("tested", ""),
            requires=d.get("requires", ""),
            requires_php=d.get("requires_php", ""),
            active_installs=int(d.get("active_installs", 0) or 0),
            last_updated=d.get("last_updated", ""),
        )


def get_plugin_info(slug: str) -> PluginInfo:
    """Fetch current metadata (incl. latest stable version) for a plugin slug."""
    q = urllib.parse.urlencode(
        {"action": "plugin_information", "request[slug]": slug}
    )
    data = _get_json(f"{API}?{q}")
    if not data or data.get("error"):
        raise LookupError(f"plugin not found on wp.org: {slug} ({data.get('error')})")
    return PluginInfo.from_api(data)


def get_latest_version(slug: str) -> str:
    return get_plugin_info(slug).version


def get_versions(slug: str) -> dict[str, str]:
    """Return {version -> download_link} for all published versions (wp.org keeps
    old release zips). Used by the version-diff (n-day) engine."""
    q = urllib.parse.urlencode({
        "action": "plugin_information",
        "request[slug]": slug,
        "request[fields][versions]": "true",
    })
    data = _get_json(f"{API}?{q}")
    if not data or data.get("error"):
        raise LookupError(f"plugin not found on wp.org: {slug} ({data.get('error')})")
    versions = data.get("versions", {}) or {}
    # drop the "trunk" pseudo-version; keep real releases only
    return {v: link for v, link in versions.items() if v.lower() != "trunk"}


def _canonical_version_url(slug: str, version: str) -> str:
    return f"https://downloads.wordpress.org/plugin/{slug}.{version}.zip"


def download_plugin_version(slug: str, version: str, base: Path | None = None,
                            force: bool = False) -> Path:
    """Download+extract a SPECIFIC version into base/<slug>-<version>/ (kept
    separate from the latest working copy). Returns the extracted plugin path.

    Old-version zips are fetched from the canonical wp.org URL; only used by the
    n-day version-diff analysis, sequential + polite like the rest of wporg.
    """
    base = base or config.PLUGINS_DIR
    base.mkdir(parents=True, exist_ok=True)
    dest_parent = base / f"{slug}-{version}"
    dest = dest_parent / slug
    if dest.exists() and not force:
        return dest

    # prefer the versions map link; fall back to the canonical URL
    try:
        link = get_versions(slug).get(version, "")
    except Exception:
        link = ""
    link = link or _canonical_version_url(slug, version)

    req = urllib.request.Request(link, headers={"User-Agent": config.USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp:
        blob = resp.read()
    if dest_parent.exists():
        shutil.rmtree(dest_parent)
    dest_parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        zf.extractall(dest_parent)
    if not dest.exists():
        # some zips extract to a differently-named top dir; take the sole child
        children = [p for p in dest_parent.iterdir() if p.is_dir()]
        if len(children) == 1:
            return children[0]
        raise RuntimeError(f"unexpected zip layout for {slug} {version}")
    return dest


def query_plugins(browse: str = "popular", per_page: int = 20, page: int = 1) -> list[dict]:
    """List plugins (browse = popular|new|updated|top-rated). Returns raw dicts."""
    q = urllib.parse.urlencode(
        {
            "action": "query_plugins",
            "request[browse]": browse,
            "request[per_page]": per_page,
            "request[page]": page,
            "request[fields][sections]": "false",
        }
    )
    data = _get_json(f"{API}?{q}")
    return data.get("plugins", [])


def search_plugins(search: str | None = None, tag: str | None = None,
                   browse: str | None = None, per_page: int = 100,
                   page: int = 1) -> list[dict]:
    """Flexible plugin query by search term / tag / browse. Returns raw dicts
    including slug, version, active_installs, last_updated, rating."""
    params = {
        "action": "query_plugins",
        "request[per_page]": per_page,
        "request[page]": page,
        "request[fields][sections]": "false",
        "request[fields][active_installs]": "true",
        "request[fields][last_updated]": "true",
    }
    if search:
        params["request[search]"] = search
    if tag:
        params["request[tag]"] = tag
    if browse:
        params["request[browse]"] = browse
    data = _get_json(f"{API}?{urllib.parse.urlencode(params)}")
    return data.get("plugins", [])


def _local_meta_path(slug: str, base: Path) -> Path:
    return base / slug / ".rt-meta.json"


def read_local_meta(slug: str, base: Path | None = None) -> dict | None:
    base = base or config.PLUGINS_DIR
    p = _local_meta_path(slug, base)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return None


@dataclass
class FetchResult:
    slug: str
    version: str
    path: Path
    sha256: str
    download_link: str
    already_latest: bool
    fetched_at: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["path"] = str(self.path)
        return d


def download_plugin(
    slug: str,
    base: Path | None = None,
    force: bool = False,
) -> FetchResult:
    """Download + extract the LATEST stable version of `slug` into base/<slug>/.

    If a local copy already matches the latest version, extraction is skipped
    unless force=True. Always queries the API first to confirm 'latest'.
    """
    base = base or config.PLUGINS_DIR
    base.mkdir(parents=True, exist_ok=True)

    info = get_plugin_info(slug)
    if not info.download_link:
        raise LookupError(f"no download_link for {slug}")

    local = read_local_meta(slug, base)
    if local and local.get("version") == info.version and not force:
        dest = base / slug
        return FetchResult(
            slug=slug,
            version=info.version,
            path=dest,
            sha256=local.get("sha256", ""),
            download_link=info.download_link,
            already_latest=True,
            fetched_at=local.get("fetched_at", ""),
        )

    # Download zip into memory, verify, extract.
    req = urllib.request.Request(
        info.download_link, headers={"User-Agent": config.USER_AGENT}
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        blob = resp.read()
    sha256 = hashlib.sha256(blob).hexdigest()

    dest = base / slug
    if dest.exists():
        shutil.rmtree(dest)

    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        # Plugin zips contain a top-level <slug>/ dir; extract into base.
        zf.extractall(base)

    if not dest.exists():
        # Some zips use a different top dir; find the single extracted dir.
        raise RuntimeError(
            f"extracted archive did not produce {dest}; check zip layout for {slug}"
        )

    meta = {
        "slug": slug,
        "name": info.name,
        "version": info.version,
        "author": info.author,
        "download_link": info.download_link,
        "sha256": sha256,
        "active_installs": info.active_installs,
        "requires_php": info.requires_php,
        "tested": info.tested,
        "fetched_at": _now(),
    }
    _local_meta_path(slug, base).write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    return FetchResult(
        slug=slug,
        version=info.version,
        path=dest,
        sha256=sha256,
        download_link=info.download_link,
        already_latest=False,
        fetched_at=meta["fetched_at"],
    )


def download_many(slugs: list[str], base: Path | None = None, force: bool = False):
    """Sequentially download multiple plugins, yielding FetchResult per slug."""
    for i, slug in enumerate(slugs):
        try:
            res = download_plugin(slug, base=base, force=force)
            yield res
        except Exception as e:  # noqa: BLE001 - report and continue bulk run
            yield e
        if i < len(slugs) - 1:
            time.sleep(config.DOWNLOAD_DELAY)

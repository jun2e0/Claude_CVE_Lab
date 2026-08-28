"""Regression for theme-target support in the download pipeline (added 2026-08-28).

The mVDP scope list selects THEMES as targets (e.g. `astra`), but bulk_scan/scan_plugin
only ever hit the wordpress.org PLUGIN API/download, so themes 404'd and were silently
dropped (2026-08-27 "3 theme-404", 2026-08-28 astra 404). The fix: wporg.download_plugin
falls back to the themes API/URL on a plugin miss and extracts into themes/<slug>/, tagging
FetchResult.kind='theme' so the rest of the pipeline (engine8 sweep, report, KB, venue)
treats plugin and theme uniformly.

Covers:
  * get_theme_info parses a themes-API record (incl. dict author normalization).
  * _try_plugin_info swallows 'not a plugin' (LookupError / HTTP 404) but re-raises real errors.
  * get_target_info falls back plugin -> theme.
  * download_plugin: plugin path unchanged (kind='plugin'); theme fallback lands in
    THEMES_DIR/<slug>, kind='theme', .rt-meta.json records kind.
  * a slug that is neither plugin nor theme still raises LookupError (no silent drop).

Fully offline: the wp.org metadata calls and the zip download are both monkeypatched.

Run:  python scripts/tests/test_theme_fallback.py
"""
import io
import json
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import wporg  # noqa: E402

fails = 0


def ok(name, cond):
    global fails
    print("%s  %s" % ("PASS" if cond else "FAIL", name))
    fails += 0 if cond else 1


def make_zip(top: str) -> bytes:
    """A minimal plugin/theme zip: a single top-level <slug>/ dir, like wp.org ships."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{top}/style.css", "/* x */\n")
        zf.writestr(f"{top}/functions.php", "<?php\n")
    return buf.getvalue()


class _Resp:
    def __init__(self, blob):
        self._b = blob

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# ---- get_theme_info parses the themes API (dict author -> display string) ------------------
_orig_get_json = wporg._get_json
try:
    wporg._get_json = lambda url, timeout=30: {
        "slug": "astra", "name": "Astra", "version": "4.11.11",
        "author": {"user_nicename": "brainstormforce", "display_name": "Brainstorm Force"},
        "download_link": "https://downloads.wordpress.org/theme/astra.4.11.11.zip",
        "active_installs": 1000000, "last_updated": "2026-08-01 10:00:00",
    }
    ti = wporg.get_theme_info("astra")
    ok("get_theme_info kind is theme", ti.kind == "theme")
    ok("get_theme_info version parsed", ti.version == "4.11.11")
    ok("get_theme_info normalizes dict author", ti.author == "Brainstorm Force")
    ok("get_theme_info download_link is the theme URL",
       ti.download_link.startswith("https://downloads.wordpress.org/theme/"))
    ok("get_theme_info active_installs parsed", ti.active_installs == 1000000)

    # error/empty payload -> LookupError, never a silent empty record
    wporg._get_json = lambda url, timeout=30: {"error": "Theme not found"}
    try:
        wporg.get_theme_info("nope-not-a-theme")
        ok("get_theme_info raises on error payload", False)
    except LookupError:
        ok("get_theme_info raises on error payload", True)
finally:
    wporg._get_json = _orig_get_json

# ---- _try_plugin_info: 'not a plugin' -> None; real errors re-raise ------------------------
_orig_gpi = wporg.get_plugin_info
try:
    def _raise_lookup(slug):
        raise LookupError("plugin not found")
    wporg.get_plugin_info = _raise_lookup
    ok("_try_plugin_info returns None on LookupError", wporg._try_plugin_info("astra") is None)

    def _raise_404(slug):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, None)
    wporg.get_plugin_info = _raise_404
    ok("_try_plugin_info returns None on HTTP 404", wporg._try_plugin_info("astra") is None)

    def _raise_500(slug):
        raise urllib.error.HTTPError("u", 500, "Server Error", {}, None)
    wporg.get_plugin_info = _raise_500
    try:
        wporg._try_plugin_info("astra")
        ok("_try_plugin_info re-raises non-404 HTTPError", False)
    except urllib.error.HTTPError:
        ok("_try_plugin_info re-raises non-404 HTTPError", True)
finally:
    wporg.get_plugin_info = _orig_gpi

# ---- get_target_info falls back plugin -> theme --------------------------------------------
_orig_gpi = wporg.get_plugin_info
_orig_gti = wporg.get_theme_info
try:
    wporg.get_plugin_info = lambda slug: (_ for _ in ()).throw(LookupError("nope"))
    wporg.get_theme_info = lambda slug: wporg.PluginInfo(
        slug=slug, name="Astra", version="4.11.11", author="Brainstorm Force",
        download_link="https://downloads.wordpress.org/theme/astra.4.11.11.zip",
        tested="", requires="", requires_php="", active_installs=1000000,
        last_updated="2026-08-01 10:00:00", kind="theme")
    got = wporg.get_target_info("astra")
    ok("get_target_info falls back to theme", got.kind == "theme" and got.slug == "astra")
finally:
    wporg.get_plugin_info = _orig_gpi
    wporg.get_theme_info = _orig_gti

# ---- download_plugin: plugin path unchanged (kind='plugin', PLUGINS tree) ------------------
_orig_gpi = wporg.get_plugin_info
_orig_urlopen = urllib.request.urlopen
try:
    tmp_plugins = Path(tempfile.mkdtemp())
    wporg.get_plugin_info = lambda slug: wporg.PluginInfo(
        slug=slug, name="Demo", version="1.2.3", author="A",
        download_link="https://downloads.wordpress.org/plugin/demo.1.2.3.zip",
        tested="", requires="", requires_php="", active_installs=1234,
        last_updated="2026-08-01 10:00:00")  # kind defaults to 'plugin'
    blob_plugin = make_zip("demo")
    urllib.request.urlopen = lambda req, timeout=0: _Resp(blob_plugin)

    res = wporg.download_plugin("demo", base=tmp_plugins)
    ok("plugin download kind is plugin", res.kind == "plugin")
    ok("plugin extracted under the given base", res.path == tmp_plugins / "demo" and res.path.exists())
    meta = json.loads((tmp_plugins / "demo" / ".rt-meta.json").read_text(encoding="utf-8"))
    ok("plugin .rt-meta.json records kind=plugin", meta.get("kind") == "plugin")
finally:
    wporg.get_plugin_info = _orig_gpi
    urllib.request.urlopen = _orig_urlopen

# ---- download_plugin: theme FALLBACK lands in THEMES tree, kind='theme' --------------------
_orig_gpi = wporg.get_plugin_info
_orig_gti = wporg.get_theme_info
_orig_urlopen = urllib.request.urlopen
_orig_themes_dir = wporg.config.THEMES_DIR
try:
    tmp_themes = Path(tempfile.mkdtemp())
    wporg.config.THEMES_DIR = tmp_themes  # redirect the default theme tree
    # plugin API misses -> fall back to themes API
    wporg.get_plugin_info = lambda slug: (_ for _ in ()).throw(LookupError("not a plugin"))
    wporg.get_theme_info = lambda slug: wporg.PluginInfo(
        slug=slug, name="Astra", version="4.11.11", author="Brainstorm Force",
        download_link="https://downloads.wordpress.org/theme/astra.4.11.11.zip",
        tested="", requires="", requires_php="", active_installs=1000000,
        last_updated="2026-08-01 10:00:00", kind="theme")
    blob_theme = make_zip("astra")
    urllib.request.urlopen = lambda req, timeout=0: _Resp(blob_theme)

    res = wporg.download_plugin("astra")  # no base -> default resolves to THEMES_DIR
    ok("theme fallback kind is theme", res.kind == "theme")
    ok("theme extracted under THEMES_DIR (not PLUGINS_DIR)",
       res.path == tmp_themes / "astra" and res.path.exists())
    ok("theme functions.php present after extract", (tmp_themes / "astra" / "functions.php").exists())
    meta = json.loads((tmp_themes / "astra" / ".rt-meta.json").read_text(encoding="utf-8"))
    ok("theme .rt-meta.json records kind=theme", meta.get("kind") == "theme")
finally:
    wporg.get_plugin_info = _orig_gpi
    wporg.get_theme_info = _orig_gti
    urllib.request.urlopen = _orig_urlopen
    wporg.config.THEMES_DIR = _orig_themes_dir

# ---- neither plugin nor theme -> LookupError (no silent drop) ------------------------------
_orig_gpi = wporg.get_plugin_info
_orig_gti = wporg.get_theme_info
try:
    wporg.get_plugin_info = lambda slug: (_ for _ in ()).throw(LookupError("not a plugin"))
    wporg.get_theme_info = lambda slug: (_ for _ in ()).throw(LookupError("not a theme"))
    try:
        wporg.download_plugin("totally-bogus-xyz")
        ok("neither-plugin-nor-theme raises LookupError", False)
    except LookupError:
        ok("neither-plugin-nor-theme raises LookupError", True)
finally:
    wporg.get_plugin_info = _orig_gpi
    wporg.get_theme_info = _orig_gti

print("\n%d checks, %d failed" % (18, fails))
sys.exit(1 if fails else 0)

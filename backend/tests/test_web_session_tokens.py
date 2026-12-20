"""Browser session tokens live in sessionStorage, not localStorage (suite
security baseline). A source scan over web/*.js plus a Node-driven behaviour
test of the migration and cross-tab hand-off in web/brand.js."""
import pathlib
import re
import shutil
import subprocess

import pytest

from app.config import WEB_DIR

TOKEN_KEYS = ("gauntlet-token", "gauntlet-refresh", "gauntlet-partner-token")


def test_no_script_reads_or_writes_tokens_in_localstorage():
    offenders = []
    for path in sorted(WEB_DIR.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"localStorage\.(getItem|setItem)\(([^,)]+)", text):
            arg = m.group(2).strip()
            if any(k in arg for k in TOKEN_KEYS) or arg in ("TOKEN_KEY", "REFRESH_KEY"):
                offenders.append(f"{path.name}: {m.group(0)}")
    assert not offenders, offenders


def test_the_only_localstorage_token_access_is_the_one_time_migration():
    brand = (WEB_DIR / "brand.js").read_text(encoding="utf-8")
    assert "localStorage.getItem(k)" in brand and "localStorage.removeItem(k)" in brand
    app = (WEB_DIR / "app.js").read_text(encoding="utf-8")
    assert "sessionStorage.getItem(TOKEN_KEY)" in app and "sessionStorage.getItem(REFRESH_KEY)" in app
    assert not re.search(r"localStorage\.\w+\((TOKEN_KEY|REFRESH_KEY)", app)


def test_brand_js_is_the_first_script_on_every_page_that_uses_a_token():
    """The migration and the cross-tab hand-off live in brand.js, so it must
    load before any script that reads the token. Only theme.js (in <head>, so
    the saved theme applies before first paint) may come earlier; it must
    never touch a token or sessionStorage."""
    theme = (WEB_DIR / "theme.js").read_text(encoding="utf-8")
    assert "sessionStorage" not in theme and "gauntlet-token" not in theme and "gauntlet-refresh" not in theme
    for page in sorted(WEB_DIR.glob("*.html")):
        scripts = re.findall(r'<script[^>]*\bsrc="([^"]+)"', page.read_text(encoding="utf-8"))
        scripts = [s for s in scripts if s != "/theme.js"]
        uses = [s for s in scripts if s.startswith("/") and (WEB_DIR / s.lstrip("/")).is_file()
                and "gauntlet-token" in (WEB_DIR / s.lstrip("/")).read_text(encoding="utf-8")]
        if uses:
            assert scripts[0] == "/brand.js", page.name


def test_migration_and_cross_tab_handoff_behaviour():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = pathlib.Path(__file__).parent / "js" / "session_tokens.test.js"
    res = subprocess.run([node, str(script), str(WEB_DIR)], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert res.stdout.strip() == "ok"

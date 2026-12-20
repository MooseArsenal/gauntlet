"""Suite theme: bundled fonts, no third-party origin in the app's
Content-Security-Policy, and one theme script + stylesheet + favicon on every
page of the console."""
import pathlib
import re

from fastapi.testclient import TestClient

from app.main import app
from app.security_headers import _APP_CSP

WEB_DIR = pathlib.Path(__file__).resolve().parents[2] / "web"
PAGES = sorted(WEB_DIR.glob("*.html"))


def test_app_csp_names_no_third_party_origin():
    assert "http" not in _APP_CSP                       # no origin at all besides 'self' / data:
    assert "font-src 'self'" in _APP_CSP
    assert "script-src 'self';" in _APP_CSP             # still no inline script
    with TestClient(app) as client:
        csp = client.get("/index.html").headers["content-security-policy"]
    assert csp == _APP_CSP


def test_no_google_fonts_reference_anywhere():
    roots = [WEB_DIR, pathlib.Path(__file__).resolve().parents[1] / "app"]
    hits = []
    for root in roots:
        for path in root.rglob("*"):
            if path.suffix in (".html", ".css", ".js", ".py"):
                text = path.read_text(encoding="utf-8")
                if "fonts.googleapis.com" in text or "fonts.gstatic.com" in text:
                    hits.append(path.name)
    assert not hits, hits


def test_bundled_fonts_exist_and_are_served_as_woff2():
    css = (WEB_DIR / "theme.css").read_text(encoding="utf-8")
    files = re.findall(r'url\("(fonts/[^"]+\.woff2)"\)', css)
    assert len(files) == 5
    with TestClient(app) as client:
        for f in files:
            assert (WEB_DIR / f).is_file(), f
            r = client.get("/" + f)
            assert r.status_code == 200 and r.headers["content-type"] == "font/woff2", f
            assert r.content[:4] == b"wOF2"


def test_every_page_loads_the_theme_before_first_paint():
    assert len(PAGES) >= 18
    for page in PAGES:
        text = page.read_text(encoding="utf-8")
        head = text.split("</head>")[0]
        assert '<script src="/theme.js"></script>' in head, page.name
        assert head.index('href="/theme.css"') < head.index('href="/styles.css"'), page.name
        assert '<link rel="icon" type="image/svg+xml" href="/favicon.svg">' in head, page.name
        assert 'id="btnTheme"' in text, page.name       # the toggle is on every page
        assert "data-theme=" not in text, page.name     # light is the default; theme.js opts in to dark
        assert not re.search(r"<script(?![^>]*\bsrc=)", text), page.name   # no inline script


def test_theme_preference_has_one_owner():
    """Only theme.js reads or writes the saved theme."""
    for path in WEB_DIR.glob("*.js"):
        if path.name != "theme.js":
            assert "gauntlet-theme" not in path.read_text(encoding="utf-8"), path.name
    theme = (WEB_DIR / "theme.js").read_text(encoding="utf-8")
    assert '"gauntlet-theme"' in theme and 'setAttribute("data-theme", "dark")' in theme


def test_suite_palette_values():
    css = (WEB_DIR / "theme.css").read_text(encoding="utf-8")
    light, dark = css.split(':root[data-theme="dark"]')
    for token in ("--ground: #DED6C0", "--surface: #F7F3EB", "--ink: #20261E", "--line: #CBBFA4",
                  "--accent: #B0472C", "--accent-deep: #8C3620", "--azure: #3E6B72", "--crit: #9C2B1B",
                  "--radius: 10px", "--radius-sm: 7px", "--sev-critical: #9C1F17", "--sev-high: #C0392B",
                  "--sev-medium: #B9770E", "--sev-low: #1E7A46", "--sev-info: #3E6B72", "--sev-none: #7C6A55"):
        assert token in light, token
    for token in ("--ground: #12161A", "--surface: #1E242B", "--ink: #EAE6DA", "--line: #333B42",
                  "--accent: #D06A4E", "--accent-deep: #B0472C", "--azure: #5FA0AB", "--crit: #D2564A"):
        assert token in dark, token
    # No other stylesheet redeclares a palette value.
    for path in WEB_DIR.glob("*.css"):
        if path.name != "theme.css":
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"--(accent|ink|surface|ground|line|crit|good|warn|azure)[\w-]*\s*:\s*#", text), path.name

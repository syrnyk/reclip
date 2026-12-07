"""Remote preview metadata must be drawn as data, not as HTML.

The preview asks yt-dlp for a URL the user pasted, then renderCard copies the
thumbnail and the format id into HTML. These tests serve that metadata from a
local page and a DASH manifest, fetch it through /api/info, and open the real
preview.

They fail while those fields are interpolated into markup. They pass once a
thumbnail is only an image URL and a format id is only the value submitted to
/api/download, including when the strings contain quotes or markup.

Not covered here, because this path does not put them in HTML as attacker-controlled
markup: duration (formatted as a number), the quality label (built as the integer
height plus "p"), and audio mode (the card does not render the thumbnail or the
format id). Title, uploader, error text, and the page URL already go through esc().
"""

import html
import json
import os
import shutil
import socket
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[1]

THUMB_URL = 'https://cdn.example/t.jpg" onerror="window.__reclipXssThumb=1'
TITLE = "Clip <img src=x onerror=window.__reclipXssTitle=1>"
UPLOADER = "Desk <img src=x onerror=window.__reclipXssUp=1>"
# Survives yt-dlp's format-id sanitizer. The preview places it in an onclick
# attribute, whose HTML parser decodes the numeric character references.
FORMAT_ID = "'&#41;;window.__reclipXssFmt=1;void&#40;&#39;"
PLAIN_THUMB = "https://cdn.example/cover.jpg"
PLAIN_TITLE = "Plain Clip"
PLAIN_UPLOADER = "Desk"
PLAIN_FORMAT_ID = "plain720"


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _xml_attr(value):
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _wait_for_http(url, proc):
    for _ in range(50):
        if proc.poll() is not None:
            raise RuntimeError(f"server exited before {url} responded")
        try:
            urllib.request.urlopen(url, timeout=0.5).read()
            return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            threading.Event().wait(0.1)
    raise RuntimeError(f"timed out waiting for {url}")


class _MediaHandler(BaseHTTPRequestHandler):
    pages = {}
    mp4 = b""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in self.pages:
            body, content_type = self.pages[path]
        elif path == "/media/clip.mp4":
            body, content_type = self.mp4, "video/mp4"
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        return


@pytest.fixture(scope="module")
def preview():
    media_root = Path("/tmp/reclip-xss-tests")
    media_root.mkdir(parents=True, exist_ok=True)
    clip = media_root / "clip.mp4"
    subprocess.check_call(
        [
            "ffmpeg", "-y", "-f", "lavfi", "-i", "color=c=black:s=16x16:d=0.2",
            "-pix_fmt", "yuv420p", str(clip),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    media_port = _free_port()
    app_port = _free_port()
    media_base = f"http://127.0.0.1:{media_port}"
    clip_url = f"{media_base}/media/clip.mp4"

    page_html = f"""<!doctype html>
<html><head>
<meta property="og:image" content="{html.escape(THUMB_URL, quote=True)}">
<script type="application/ld+json">
{json.dumps({
    "@context": "https://schema.org",
    "@type": "VideoObject",
    "name": TITLE,
    "contentUrl": clip_url,
    "encodingFormat": "video/mp4",
    "author": {"@type": "Person", "name": UPLOADER},
})}
</script>
</head><body>clip</body></html>
"""
    plain_html = f"""<!doctype html>
<html><head>
<meta property="og:image" content="{html.escape(PLAIN_THUMB, quote=True)}">
<script type="application/ld+json">
{json.dumps({
    "@context": "https://schema.org",
    "@type": "VideoObject",
    "name": PLAIN_TITLE,
    "contentUrl": clip_url,
    "encodingFormat": "video/mp4",
    "author": {"@type": "Person", "name": PLAIN_UPLOADER},
})}
</script>
</head><body>plain</body></html>
"""
    manifest = f"""<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT1S" minBufferTime="PT1S">
  <Period>
    <AdaptationSet mimeType="video/mp4" contentType="video">
      <Representation id="{_xml_attr(PLAIN_FORMAT_ID)}" bandwidth="800000" width="1280" height="720" codecs="avc1.4d401f">
        <BaseURL>{clip_url}</BaseURL>
      </Representation>
      <Representation id="{_xml_attr(FORMAT_ID)}" bandwidth="400000" width="640" height="360" codecs="avc1.4d401e">
        <BaseURL>{clip_url}</BaseURL>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>
"""
    _MediaHandler.pages = {
        "/hostile": (page_html, "text/html; charset=utf-8"),
        "/plain": (plain_html, "text/html; charset=utf-8"),
        "/manifest.mpd": (manifest, "application/dash+xml"),
    }
    _MediaHandler.mp4 = clip.read_bytes()
    media_httpd = ThreadingHTTPServer(("127.0.0.1", media_port), _MediaHandler)
    media_thread = threading.Thread(target=media_httpd.serve_forever, daemon=True)
    media_thread.start()

    env = os.environ.copy()
    yt_dlp = shutil.which("yt-dlp")
    if yt_dlp:
        env["PATH"] = str(Path(yt_dlp).parent) + os.pathsep + env.get("PATH", "")
    else:
        local_bin = Path.home() / ".local" / "bin"
        env["PATH"] = str(local_bin) + os.pathsep + env.get("PATH", "")
    env["HOST"] = "127.0.0.1"
    env["PORT"] = str(app_port)
    app_proc = subprocess.Popen(
        ["python3", "app.py"],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    app_base = f"http://127.0.0.1:{app_port}"
    try:
        _wait_for_http(app_base + "/", app_proc)
    except Exception:
        app_proc.kill()
        media_httpd.shutdown()
        raise

    yield {"app": app_base, "media": media_base}

    app_proc.terminate()
    try:
        app_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        app_proc.kill()
    media_httpd.shutdown()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch()
        yield chromium
        chromium.close()


@pytest.fixture
def page(browser):
    tab = browser.new_page()
    tab.set_default_timeout(30000)
    tab.on("dialog", lambda dialog: dialog.dismiss())
    yield tab
    tab.close()


def _post_info(app_base, url):
    request = urllib.request.Request(
        app_base + "/api/info",
        data=json.dumps({"url": url}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode())


def _fetch(page, app_base, url):
    page.goto(app_base + "/")
    page.fill("#urls", url)
    page.click("#goBtn")
    page.wait_for_function("() => !document.getElementById('goBtn').disabled")


def _marker(page, name):
    return page.evaluate("(name) => window[name] || null", name)


def test_remote_thumbnail_is_an_image_url(preview, page):
    """A thumbnail from Open Graph must not become markup when the card is drawn."""
    url = preview["media"] + "/hostile"
    info = _post_info(preview["app"], url)
    assert info["thumbnail"] == THUMB_URL
    assert info["title"] == TITLE
    assert info["uploader"] == UPLOADER

    _fetch(page, preview["app"], url)
    page.wait_for_selector(".card-title")
    assert page.eval_on_selector(".card-title", "el => el.textContent") == TITLE
    assert page.locator(".card-title img").count() == 0
    assert _marker(page, "__reclipXssTitle") is None
    meta = page.eval_on_selector(".card-meta", "el => el.textContent")
    assert meta.startswith(UPLOADER)
    assert _marker(page, "__reclipXssUp") is None

    page.wait_for_function(
        """() => {
          const img = document.querySelector('.card-thumb img');
          return img && img.complete;
        }"""
    )
    assert _marker(page, "__reclipXssThumb") is None
    src = page.eval_on_selector(".card-thumb img", "el => el.getAttribute('src')")
    onerror = page.eval_on_selector(".card-thumb img", "el => el.getAttribute('onerror')")
    assert src == THUMB_URL
    assert onerror is None
    assert page.locator(".card-thumb *").count() == 1


def test_remote_format_id_is_submitted_as_data(preview, page):
    """Choosing a quality chip must submit that format id and must not run it."""
    url = preview["media"] + "/manifest.mpd"
    info = _post_info(preview["app"], url)
    ids = [item["id"] for item in info["formats"]]
    assert PLAIN_FORMAT_ID in ids
    assert FORMAT_ID in ids
    assert [item["label"] for item in info["formats"]] == ["720p", "360p"]

    _fetch(page, preview["app"], url)
    page.wait_for_selector(".q-chip")
    assert page.locator(".q-chip").all_inner_texts() == ["720p", "360p"]
    assert page.locator(".card-actions img, .card-actions script").count() == 0

    page.locator(".q-chip", has_text="360p").click()
    assert _marker(page, "__reclipXssFmt") is None

    captured = {}

    def _capture(route):
        captured["body"] = route.request.post_data_json
        route.abort()

    page.route("**/api/download", _capture)
    page.locator(".card-dl-btn").click()
    assert captured["body"]["format_id"] == FORMAT_ID
    assert captured["body"]["url"] == url
    assert _marker(page, "__reclipXssFmt") is None


def test_plain_thumbnail_and_format_still_render(preview, page):
    """Ordinary metadata still previews after the hostile strings are treated as data."""
    url = preview["media"] + "/plain"
    info = _post_info(preview["app"], url)
    assert info["thumbnail"] == PLAIN_THUMB
    assert info["title"] == PLAIN_TITLE

    _fetch(page, preview["app"], url)
    page.wait_for_selector(".card-thumb img")
    page.wait_for_function(
        """() => {
          const img = document.querySelector('.card-thumb img');
          return img && img.complete;
        }"""
    )
    assert page.locator(".card-title").inner_text() == PLAIN_TITLE
    src = page.eval_on_selector(".card-thumb img", "el => el.getAttribute('src')")
    assert src == PLAIN_THUMB
    assert page.eval_on_selector(".card-thumb img", "el => el.getAttribute('onerror')") is None
    assert page.locator(".q-chip").count() == 0

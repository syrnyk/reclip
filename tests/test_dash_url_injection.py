"""Security spec for caller-supplied media URLs passed to yt-dlp.

ReClip appends the JSON "url" field as the last argument of a yt-dlp
command in both POST /api/info and POST /api/download. These tests use
the real Flask routes and the installed yt-dlp binary. They fail while a
dash-prefixed value is still parsed as a yt-dlp option, and they pass
once those values are rejected before yt-dlp runs and can no longer read
a local file or execute a shell command.

A refusal that still starts the download, writes a file, or runs a command
is a failure. http URLs with a host must keep working.
"""

import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

_LOCAL_BIN = os.path.expanduser("~/.local/bin")
if os.path.isdir(_LOCAL_BIN) and _LOCAL_BIN not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = _LOCAL_BIN + os.pathsep + os.environ.get("PATH", "")

import app as reclip  # noqa: E402


def _wait_job(client, job_id, timeout=20):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        response = client.get(f"/api/status/{job_id}")
        last = response.get_json()
        if last and last.get("status") != "downloading":
            return last
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} did not finish: {last}")


class _MediaServer(http.server.BaseHTTPRequestHandler):
    clip = b""
    config = b""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/clip.mp4":
            body, content_type = self.clip, "video/mp4"
        elif path == "/config.mp4":
            body, content_type = self.config, "video/mp4"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class DashPrefixedUrlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("yt-dlp") is None:
            raise RuntimeError("yt-dlp must be on PATH to run these tests")
        if shutil.which("ffmpeg") is None:
            raise RuntimeError("ffmpeg must be on PATH to build the media fixture")

        cls.tmp = tempfile.TemporaryDirectory()
        clip_path = Path(cls.tmp.name) / "clip.mp4"
        subprocess.run(
            [
                "ffmpeg", "-y", "-loglevel", "error",
                "-f", "lavfi", "-i", "color=c=black:s=16x16:d=0.1",
                "-c:v", "libx264", "-pix_fmt", "yuv420p",
                str(clip_path),
            ],
            check=True,
        )
        _MediaServer.clip = clip_path.read_bytes()

        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MediaServer)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.client = reclip.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        self.marker = Path(self.tmp.name) / f"marker-{uuid.uuid4().hex}"
        self.secret = Path(self.tmp.name) / f"secret-{uuid.uuid4().hex}.txt"
        self.sentinel = f"RECLIP_LOCAL_FILE_SENTINEL_{uuid.uuid4().hex}"
        self.secret.write_text(self.sentinel + "\n", encoding="utf-8")
        self.created = []

    def tearDown(self):
        self.marker.unlink(missing_ok=True)
        for path in self.created:
            Path(path).unlink(missing_ok=True)

    def _media_url(self):
        return f"http://127.0.0.1:{self.port}/clip.mp4"

    def _config_bytes(self):
        # shlex must see one option token plus the media URL. The backslash
        # keeps the space inside the --exec value.
        option = "--exec=video:touch\\ " + str(self.marker)
        return f"{option}\n{self._media_url()}\n".encode()

    def _download(self, url, format_choice):
        return self.client.post(
            "/api/download",
            json={"url": url, "format": format_choice},
        )

    def _finish_if_started(self, response):
        body = response.get_json(silent=True) or {}
        job_id = body.get("job_id") if isinstance(body, dict) else None
        if not job_id:
            return None
        return _wait_job(self.client, job_id)

    def _assert_no_command_and_no_new_files(self, before):
        if not self.marker.exists():
            # A refusal can return before a background download thread runs.
            deadline = time.time() + 2
            while time.time() < deadline and not self.marker.exists():
                time.sleep(0.1)
        self.assertFalse(
            self.marker.exists(),
            f"yt-dlp executed a shell command that created {self.marker}",
        )
        after = set(os.listdir(reclip.DOWNLOAD_DIR))
        self.assertEqual(
            before,
            after,
            "request wrote or removed a download file before it was refused",
        )

    def _assert_info_refuses_option(self, url):
        self.marker.unlink(missing_ok=True)
        before = set(os.listdir(reclip.DOWNLOAD_DIR))
        response = self.client.post("/api/info", json={"url": url})
        text = response.get_data(as_text=True)
        self.assertNotIn(self.sentinel, text)
        self._assert_no_command_and_no_new_files(before)
        self.assertEqual(response.status_code, 400, text)

    def _assert_download_refuses_option(self, url, format_choice):
        self.marker.unlink(missing_ok=True)
        before = set(os.listdir(reclip.DOWNLOAD_DIR))
        response = self._download(url, format_choice)
        text = response.get_data(as_text=True)
        self.assertNotIn(self.sentinel, text)
        status = self._finish_if_started(response)
        if status is not None:
            self.assertNotIn(self.sentinel, json.dumps(status))
        self._assert_no_command_and_no_new_files(before)
        self.assertEqual(response.status_code, 400, text)

    def _plant_config_download(self):
        _MediaServer.config = self._config_bytes()
        response = self._download(f"http://127.0.0.1:{self.port}/config.mp4", "video")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        job_id = response.get_json()["job_id"]
        status = _wait_job(self.client, job_id)
        self.assertEqual(status.get("status"), "done", status)
        saved = Path(reclip.DOWNLOAD_DIR) / f"{job_id}.mp4"
        self.created.append(saved)
        self.assertTrue(saved.is_file(), status)
        self.assertIn(b"--exec=video:touch", saved.read_bytes())
        self.assertFalse(self.marker.exists(), "planting the config file executed a command")
        return saved

    def test_http_media_url_still_downloads(self):
        info = self.client.post("/api/info", json={"url": self._media_url()})
        self.assertEqual(info.status_code, 200, info.get_data(as_text=True))
        self.assertEqual(info.get_json().get("title"), "clip")

        response = self._download(self._media_url(), "video")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        job_id = response.get_json()["job_id"]
        status = _wait_job(self.client, job_id)
        self.assertEqual(status.get("status"), "done", status)
        saved = Path(reclip.DOWNLOAD_DIR) / f"{job_id}.mp4"
        self.created.append(saved)
        self.assertTrue(saved.is_file())

    def test_info_batch_file_option_does_not_read_local_file(self):
        self._assert_info_refuses_option(f"--batch-file={self.secret}")

    def test_info_short_batch_option_does_not_read_local_file(self):
        self._assert_info_refuses_option(f"-a{self.secret}")

    def test_info_strips_whitespace_before_rejecting_option(self):
        self._assert_info_refuses_option(f"  \t\n--batch-file={self.secret}")

    def test_download_video_batch_file_option_does_not_read_local_file(self):
        self._assert_download_refuses_option(f"--batch-file={self.secret}", "video")

    def test_download_audio_batch_file_option_does_not_read_local_file(self):
        self._assert_download_refuses_option(f"--batch-file={self.secret}", "audio")

    def test_info_config_locations_does_not_execute_command(self):
        saved = self._plant_config_download()
        self._assert_info_refuses_option(f"--config-locations={saved}")

    def test_download_video_config_locations_does_not_execute_command(self):
        saved = self._plant_config_download()
        self._assert_download_refuses_option(f"--config-locations={saved}", "video")

    def test_download_audio_config_locations_does_not_execute_command(self):
        saved = self._plant_config_download()
        self._assert_download_refuses_option(f"--config-locations={saved}", "audio")


if __name__ == "__main__":
    unittest.main()

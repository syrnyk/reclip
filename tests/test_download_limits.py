"""Security regression tests for unbounded media downloads.

The suite fails while the vulnerability is present and should pass once
downloads are bounded. A fix has to enforce every limit below. Requests
are sent to the real Flask app on a threaded Werkzeug server, which is
what ``app.run`` uses, and the app shells out to the real ``yt-dlp``.

Contract
--------
* ``MAX_CONCURRENT`` (2) yt-dlp jobs may be in progress at once. This
  budget is shared by ``POST /api/download`` and ``POST /api/info``.
  The decision and the start of the job must be one atomic section: a
  burst of parallel requests must not sneak past the cap.
* A request that arrives while the cap is full returns HTTP 429, does
  not contact the media URL, and does not create a file.
* A slot is released when the job exits, including when the process
  fails. The next request can then run.
* ``GET /api/file/<id>`` removes that job's files after the bytes have
  been sent. A failed download leaves nothing in the download directory
  either (partials included).
* With ``RECLIP_MAX_DOWNLOAD_BYTES`` unset, the default ceiling is
  1 GiB. A response advertising a larger ``Content-Length`` is rejected
  before the body is stored.
* ``RECLIP_MAX_DOWNLOAD_BYTES``, when set, is read on each request
  (not only at import). A body with no ``Content-Length`` — chunked
  encoding — must stop once that many bytes have been stored. yt-dlp
  may already have written the block it is reading, and that block can
  be as large as 4 MiB, so the file may overshoot the ceiling by one
  block. The job must then end in ``error`` and must not keep reading.

Run:

    PATH="$HOME/.local/bin:$PATH" python3 -m unittest tests.test_download_limits -v

``yt-dlp`` and ``ffmpeg`` must be on ``PATH``. The TimeoutExpired branch
inside ``run_download`` (the hardcoded 300s ``subprocess.run`` timeout)
is not waited out here; the size ceiling is what stops a large body
from occupying that window.
"""

import json
import logging
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import app as appmod
from werkzeug.serving import make_server

MAX_CONCURRENT = 2
BURST = 6
# Default ceiling the server must apply when the operator sets nothing.
# One request must not be able to fill the disk.
DEFAULT_MAX_DOWNLOAD_BYTES = 1 << 30
# Operator override, read on every download request.
MAX_DOWNLOAD_ENV = "RECLIP_MAX_DOWNLOAD_BYTES"
# yt-dlp 2026.12.06 HttpFD grows a read up to this (best_block_size).
YTDLP_MAX_BLOCK = 4 * 1024 * 1024
# Body bytes we are willing to see stored for a Content-Length that
# already exceeds the default ceiling. Vulnerable code stores far more.
CONTENT_LENGTH_STORED_BUDGET = 1 * 1024 * 1024


class _MediaServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, tiny):
        self.tiny = tiny
        self.lock = threading.Lock()
        self.paths = []
        self.body_bytes = 0
        self.hold = threading.Event()
        super().__init__(("127.0.0.1", 0), _MediaHandler)

    def record(self, path):
        with self.lock:
            self.paths.append(path)

    def add_body(self, n):
        with self.lock:
            self.body_bytes += n

    def snapshot(self):
        with self.lock:
            return list(self.paths), self.body_bytes

    def reset_counters(self):
        with self.lock:
            self.paths = []
            self.body_bytes = 0


class _MediaHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_HEAD(self):
        path = self.path.split("?", 1)[0]
        self.server.record(path)
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        self.server.record(path)
        # Capture the event now so a later swap cannot strand or release us.
        hold = self.server.hold
        try:
            if path.startswith("/stall/"):
                hold.wait()
                return
            if path.startswith("/tiny"):
                body = self.server.tiny
                self._fixed(body, len(body))
                return
            if path.startswith("/oversize/"):
                # Larger than the default 1 GiB ceiling. The client must
                # stop from the header alone; only a modest prefix is offered.
                self._fixed(b"\0" * 65536, (1 << 30) + 1, offered=8 * 1024 * 1024)
                hold.wait()
                return
            if path.startswith("/chunked/"):
                self._chunked(12 * 1024 * 1024)
                hold.wait()
                return
            if path.startswith("/partial/"):
                self._fixed(b"\0" * 65536, 10_000_000, offered=256 * 1024)
                hold.wait()
                return
            self.send_error(404)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _fixed(self, chunk, content_length, offered=None):
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Content-Length", str(content_length))
        self.send_header("Accept-Ranges", "none")
        self.end_headers()
        remaining = content_length if offered is None else min(offered, content_length)
        view = chunk
        while remaining > 0:
            piece = view[: min(len(view), remaining)]
            self.wfile.write(piece)
            self.wfile.flush()
            self.server.add_body(len(piece))
            remaining -= len(piece)

    def _chunked(self, total):
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunk = b"\0" * 65536
        remaining = total
        while remaining > 0:
            piece = chunk[: min(len(chunk), remaining)]
            self.wfile.write(f"{len(piece):X}\r\n".encode("ascii"))
            self.wfile.write(piece)
            self.wfile.write(b"\r\n")
            self.wfile.flush()
            self.server.add_body(len(piece))
            remaining -= len(piece)


class DownloadLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        local_bin = os.path.expanduser("~/.local/bin")
        os.environ["PATH"] = local_bin + os.pathsep + os.environ.get("PATH", "")
        cls.tmpdir = tempfile.mkdtemp(prefix="reclip-limits-")
        cls.download_dir = os.path.join(cls.tmpdir, "downloads")
        os.makedirs(cls.download_dir)
        tiny_path = os.path.join(cls.tmpdir, "tiny.mp4")
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=black:s=160x120:d=0.3",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=0.3",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-shortest",
                tiny_path,
            ],
            check=True,
        )
        with open(tiny_path, "rb") as fh:
            cls.tiny = fh.read()
        cls.media = _MediaServer(cls.tiny)
        cls.media_thread = threading.Thread(target=cls.media.serve_forever, daemon=True)
        cls.media_thread.start()
        cls.media_base = f"http://127.0.0.1:{cls.media.server_address[1]}"

        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        appmod.DOWNLOAD_DIR = cls.download_dir
        appmod.jobs.clear()
        cls.httpd = make_server("127.0.0.1", 0, appmod.app, threaded=True)
        cls.http_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.http_thread.start()
        cls.api = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.media.hold.set()
        cls.httpd.shutdown()
        cls.media.shutdown()
        cls._kill_matching()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self):
        os.environ.pop(MAX_DOWNLOAD_ENV, None)
        self._release_and_reap()
        appmod.jobs.clear()
        self._clear_dir()
        self.media.reset_counters()
        self.media.hold = threading.Event()

    def tearDown(self):
        os.environ.pop(MAX_DOWNLOAD_ENV, None)
        self._release_and_reap()

    @classmethod
    def _kill_matching(cls):
        needles = (cls.download_dir.encode(), cls.media_base.encode())
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            raw = cls._cmdline(pid)
            if any(needle in raw for needle in needles):
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except OSError:
                    pass

    def _release_and_reap(self):
        self.media.hold.set()
        self._kill_matching()
        deadline = time.time() + 3
        while time.time() < deadline and self._our_pids():
            time.sleep(0.05)
        self._kill_matching()

    def _our_pids(self):
        needles = (self.download_dir.encode(), self.media_base.encode())
        found = []
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            raw = self._cmdline(pid)
            if any(needle in raw for needle in needles):
                found.append(pid)
        return found

    def _clear_dir(self):
        for name in os.listdir(self.download_dir):
            path = os.path.join(self.download_dir, name)
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    os.remove(path)
                except OSError:
                    pass

    def _dir_size(self):
        total = 0
        for root, _dirs, files in os.walk(self.download_dir):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(root, name))
                except OSError:
                    pass
        return total

    def _files(self):
        found = []
        for root, _dirs, files in os.walk(self.download_dir):
            for name in files:
                found.append(os.path.relpath(os.path.join(root, name), self.download_dir))
        return sorted(found)

    def _post(self, path, payload, timeout=10):
        req = urllib.request.Request(
            self.api + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except TimeoutError:
            # The request is still inside the view. Callers treat this as
            # "was not rejected" and fail the cap assertion.
            return None, b""
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError) or "timed out" in str(exc.reason):
                return None, b""
            raise

    def _get(self, path, timeout=10):
        with urllib.request.urlopen(self.api + path, timeout=timeout) as resp:
            return resp.status, resp.read()

    def _status(self, job_id):
        _code, raw = self._get(f"/api/status/{job_id}")
        return json.loads(raw)

    def _wait_status(self, job_id, wanted, timeout=20):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = self._status(job_id)
            if last.get("status") in wanted:
                return last
            time.sleep(0.1)
        self.fail(f"job {job_id} stayed {last}, wanted {wanted}")

    def _fetched(self, token):
        paths, _bytes = self.media.snapshot()
        return any(token in path for path in paths)

    def _burst(self, path, payloads, timeout):
        barrier = threading.Barrier(len(payloads))
        results = [None] * len(payloads)

        def run(index, payload):
            barrier.wait()
            results[index] = self._post(path, payload, timeout=timeout)

        threads = [
            threading.Thread(target=run, args=(i, payload))
            for i, payload in enumerate(payloads)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=timeout + 5)
        return results

    def test_parallel_downloads_cannot_pass_the_cap(self):
        payloads = []
        for i in range(BURST):
            token = f"burst-{i}"
            fmt = "audio" if i % 2 else "video"
            body = {
                "url": f"{self.media_base}/stall/{token}.mp4",
                "format": fmt,
                "title": "burst",
            }
            if i % 3 == 0:
                body["format_id"] = "mp4"
            payloads.append((token, body))

        results = self._burst(
            "/api/download",
            [body for _token, body in payloads],
            timeout=10,
        )
        # Late starts still count. The media host is local, so a job that
        # was actually started has connected well before this.
        time.sleep(1.5)

        accepted = []
        rejected_tokens = []
        for (token, _body), result in zip(payloads, results):
            self.assertIsNotNone(result, f"{token} never returned")
            status, raw = result
            if status == 200:
                accepted.append(token)
                job_id = json.loads(raw).get("job_id")
                self.assertTrue(job_id)
            else:
                self.assertEqual(
                    status,
                    429,
                    f"{token} returned {status} {raw!r}; expected 429 once {MAX_CONCURRENT} jobs are running",
                )
                payload = json.loads(raw or b"{}")
                self.assertFalse(payload.get("job_id"))
                rejected_tokens.append(token)

        self.assertEqual(
            len(accepted),
            MAX_CONCURRENT,
            f"accepted {[token for token in accepted]} of a {BURST}-wide burst; "
            f"only {MAX_CONCURRENT} downloads may start",
        )
        for token in rejected_tokens:
            self.assertFalse(
                self._fetched(token),
                f"rejected download {token} still reached the media host",
            )
        self.assertLessEqual(len(self._our_pids()), MAX_CONCURRENT)

    def test_full_cap_rejects_the_next_download_with_no_side_effects(self):
        held = []
        for i in range(MAX_CONCURRENT):
            token = f"held-{i}"
            status, raw = self._post(
                "/api/download",
                {"url": f"{self.media_base}/stall/{token}.mp4", "format": "video"},
            )
            self.assertEqual(status, 200, raw)
            held.append(token)
        self._wait_until(lambda: all(self._fetched(token) for token in held), 10)

        paths_before, _ = self.media.snapshot()
        files_before = self._files()
        token = "rejected-next"
        status, raw = self._post(
            "/api/download",
            {
                "url": f"{self.media_base}/stall/{token}.mp4",
                "format": "audio",
                "format_id": "mp4",
            },
        )
        self.assertEqual(status, 429, raw)
        self.assertFalse(json.loads(raw or b"{}").get("job_id"))
        time.sleep(1.0)
        paths_after, _ = self.media.snapshot()
        self.assertEqual(
            paths_after,
            paths_before,
            "a rejected download opened a connection or fetched the media URL",
        )
        self.assertEqual(
            self._files(),
            files_before,
            "a rejected download created or deleted a file",
        )
        self.assertFalse(self._fetched(token))

    def test_slot_is_released_after_the_job_exits(self):
        tokens = []
        for i in range(MAX_CONCURRENT):
            token = f"release-{i}"
            status, raw = self._post(
                "/api/download",
                {"url": f"{self.media_base}/stall/{token}.mp4", "format": "video"},
            )
            self.assertEqual(status, 200, raw)
            tokens.append(json.loads(raw)["job_id"])
        self._wait_until(lambda: len(self._our_pids()) >= MAX_CONCURRENT, 10)

        blocked, _ = self._post(
            "/api/download",
            {"url": f"{self.media_base}/stall/still-blocked.mp4", "format": "video"},
        )
        self.assertEqual(blocked, 429)

        self._release_and_reap()
        for job_id in tokens:
            self._wait_status(job_id, {"error"}, timeout=10)

        token = "after-release"
        status, raw = self._post(
            "/api/download",
            {"url": f"{self.media_base}/stall/{token}.mp4", "format": "video"},
        )
        self.assertEqual(
            status,
            200,
            f"cap stayed full after the previous jobs exited: {status} {raw!r}",
        )
        self._wait_until(lambda: self._fetched(token), 10)

    def test_parallel_info_lookups_share_the_download_cap(self):
        payloads = []
        for i in range(BURST):
            token = f"info-{i}"
            payloads.append((token, {"url": f"{self.media_base}/stall/{token}.mp4"}))
        results = self._burst("/api/info", [body for _token, body in payloads], timeout=2)
        time.sleep(1.0)

        in_flight = []
        rejected = []
        for (token, _body), result in zip(payloads, results):
            self.assertIsNotNone(result)
            status, raw = result
            if status is None:
                in_flight.append(token)
            else:
                self.assertEqual(status, 429, f"{token} -> {status} {raw!r}")
                rejected.append(token)

        self.assertEqual(len(in_flight), MAX_CONCURRENT, results)
        self.assertEqual(len(rejected), BURST - MAX_CONCURRENT)
        for token in rejected:
            self.assertFalse(
                self._fetched(token),
                f"rejected info lookup {token} still started a download",
            )

    def test_info_is_rejected_while_downloads_fill_the_cap(self):
        for i in range(MAX_CONCURRENT):
            status, raw = self._post(
                "/api/download",
                {"url": f"{self.media_base}/stall/mix-{i}.mp4", "format": "video"},
            )
            self.assertEqual(status, 200, raw)
        self._wait_until(lambda: len(self._our_pids()) >= MAX_CONCURRENT, 10)

        token = "info-while-full"
        started = time.time()
        status, raw = self._post(
            "/api/info",
            {"url": f"{self.media_base}/stall/{token}.mp4"},
            timeout=3,
        )
        elapsed = time.time() - started
        self.assertEqual(status, 429, f"info ran while downloads filled the cap: {status} {raw!r}")
        self.assertLess(elapsed, 2.5, "info blocked instead of being rejected")
        time.sleep(0.5)
        self.assertFalse(self._fetched(token))
        self.assertLessEqual(len(self._our_pids()), MAX_CONCURRENT)

    def test_file_is_deleted_after_it_is_sent(self):
        for fmt, extra in (
            ("video", {}),
            ("audio", {}),
            ("video", {"format_id": "mp4"}),
        ):
            with self.subTest(format=fmt, extra=extra):
                self._reset_jobs()
                token = f"tiny-{fmt}-{extra.get('format_id', 'default')}"
                status, raw = self._post(
                    "/api/download",
                    {
                        "url": f"{self.media_base}/tiny/{token}.mp4",
                        "format": fmt,
                        "title": "Clip Title",
                        **extra,
                    },
                )
                self.assertEqual(status, 200, raw)
                job_id = json.loads(raw)["job_id"]
                info = self._wait_status(job_id, {"done", "error"}, timeout=30)
                self.assertEqual(info.get("status"), "done", info)
                stored = self._files()
                self.assertTrue(stored, "download reported done without a file")
                code, body = self._get(f"/api/file/{job_id}")
                self.assertEqual(code, 200)
                self.assertGreater(len(body), 0)
                deadline = time.time() + 2
                while time.time() < deadline and self._files():
                    time.sleep(0.05)
                self.assertEqual(
                    self._files(),
                    [],
                    "file remained on disk after it was sent to the client",
                )

    def test_failed_download_leaves_no_partial_files(self):
        for fmt, extra in (
            ("video", {}),
            ("audio", {}),
            ("video", {"format_id": "mp4"}),
        ):
            with self.subTest(format=fmt, extra=extra):
                self._reset_jobs()
                token = f"partial-{fmt}"
                status, raw = self._post(
                    "/api/download",
                    {
                        "url": f"{self.media_base}/partial/{token}.mp4",
                        "format": fmt,
                        **extra,
                    },
                )
                self.assertEqual(status, 200, raw)
                job_id = json.loads(raw)["job_id"]
                self._wait_until(lambda: self._dir_size() > 0, 15)
                self._kill_matching()
                info = self._wait_status(job_id, {"error"}, timeout=10)
                self.assertEqual(info.get("status"), "error", info)
                deadline = time.time() + 2
                while time.time() < deadline and self._files():
                    time.sleep(0.05)
                self.assertEqual(
                    self._files(),
                    [],
                    "partial download files were left behind after failure",
                )

    def test_content_length_above_the_default_cap_is_not_stored(self):
        self.assertNotIn(MAX_DOWNLOAD_ENV, os.environ)
        for fmt, extra in (
            ("video", {}),
            ("audio", {}),
            ("video", {"format_id": "mp4"}),
        ):
            with self.subTest(format=fmt, extra=extra):
                self._reset_jobs()
                token = f"oversize-{fmt}-{extra.get('format_id', 'default')}"
                status, raw = self._post(
                    "/api/download",
                    {
                        "url": f"{self.media_base}/oversize/{token}.mp4",
                        "format": fmt,
                        **extra,
                    },
                )
                self.assertEqual(status, 200, raw)
                job_id = json.loads(raw)["job_id"]
                info = self._wait_until_download_limited(
                    job_id,
                    stored_budget=CONTENT_LENGTH_STORED_BUDGET,
                )
                self.assertEqual(info.get("status"), "error", info)
                self.assertLess(
                    self._dir_size(),
                    CONTENT_LENGTH_STORED_BUDGET,
                    "body of a file larger than the default cap was stored",
                )
                self.assertFalse(
                    self._pids_for(token),
                    "oversized download was still running after it should have stopped",
                )

    def test_chunked_download_stops_at_the_configured_byte_cap(self):
        limit = 1 * 1024 * 1024
        os.environ[MAX_DOWNLOAD_ENV] = str(limit)
        allowed = limit + YTDLP_MAX_BLOCK
        for fmt, extra in (
            ("video", {}),
            ("audio", {}),
            ("video", {"format_id": "mp4"}),
        ):
            with self.subTest(format=fmt, extra=extra):
                self._reset_jobs()
                token = f"chunked-{fmt}-{extra.get('format_id', 'default')}"
                status, raw = self._post(
                    "/api/download",
                    {
                        "url": f"{self.media_base}/chunked/{token}.mp4",
                        "format": fmt,
                        **extra,
                    },
                )
                self.assertEqual(status, 200, raw)
                job_id = json.loads(raw)["job_id"]
                info = self._wait_until_download_limited(job_id, stored_budget=allowed)
                self.assertEqual(info.get("status"), "error", info)
                self.assertLessEqual(self._dir_size(), allowed)
                self.assertGreater(
                    self.media.snapshot()[1],
                    0,
                    "chunked server was never read; the cap was not exercised",
                )
                self.assertFalse(self._pids_for(token))

    def _reset_jobs(self):
        self._release_and_reap()
        appmod.jobs.clear()
        self._clear_dir()
        self.media.reset_counters()
        self.media.hold = threading.Event()

    def _wait_until(self, predicate, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail("condition was not met in time")

    def _wait_until_download_limited(self, job_id, stored_budget):
        deadline = time.time() + 15
        last = None
        while time.time() < deadline:
            last = self._status(job_id)
            size = self._dir_size()
            if size > stored_budget:
                self.fail(
                    f"stored {size} bytes, past the {stored_budget} byte budget, "
                    f"while status was {last}"
                )
            if last.get("status") == "error" and size <= stored_budget:
                return last
            if last.get("status") == "done":
                self.fail(f"oversized download was marked done: {last}, stored {size}")
            time.sleep(0.05)
        self.fail(f"download was not stopped: status {last}, stored {self._dir_size()} bytes")

    def _pids_for(self, token):
        needle = token.encode()
        return [pid for pid in self._our_pids() if self._cmdline(pid).find(needle) != -1]

    @staticmethod
    def _cmdline(pid):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                return fh.read()
        except OSError:
            return b""


if __name__ == "__main__":
    unittest.main()

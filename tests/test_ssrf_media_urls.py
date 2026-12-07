"""Spec tests for unrestricted URLs on the media info and download API.

They fail while a caller of /api/info or /api/download can make this process
request a loopback, private, link-local, or unspecified address and read the
response back. They pass once every such target is refused before a socket is
opened and before any download file is created.

Covered callers: /api/info, /api/download (video, audio, and format_id).
Covered targets: IP literals, non-canonical spellings, hostnames (hosts file
and DNS), HTTP redirects, and a name whose first lookup is a public address
and whose later lookup is loopback. A refusal that only inspects the original
URL string, or only the first lookup, still fails.
"""

import glob
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

os.environ["PATH"] = os.path.expanduser("~/.local/bin") + os.pathsep + os.environ.get("PATH", "")

import app as reclip  # noqa: E402

MARKER = b"SSRF-BODY-MARKER-reclip\n"
PUBLIC_BODY = b"public-hop-body\n"
HOSTS_BEGIN = "# BEGIN reclip-ssrf-tests\n"
HOSTS_END = "# END reclip-ssrf-tests\n"
ORACLE_SNIPPETS = (b"Connection refused", b"Errno", b"Unable to download", b"timed out")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with self.server.lock:
            self.server.hits.append(path)
            location = self.server.redirects.get(path)
            body = self.server.body
        if location is not None:
            encoded = location.encode()
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class _Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, body, family=socket.AF_INET):
        self.address_family = family
        self.body = body
        self.redirects = {}
        self.hits = []
        self.lock = threading.Lock()
        super().__init__(address, _Handler)


def _run(cmd, data=None, check=True):
    return subprocess.run(cmd, input=data, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _ip_is_local(ip):
    result = _run(["ip", "route", "get", ip], check=False)
    text = result.stdout.decode()
    return result.returncode == 0 and " dev lo " in f" {text} "


def _ensure_local(ip, prefix):
    if _ip_is_local(ip):
        return
    _run(["sudo", "ip", "addr", "add", f"{ip}/{prefix}", "dev", "lo"], check=False)
    if not _ip_is_local(ip):
        raise RuntimeError(f"{ip} is not routed locally; refusing to contact it")


class _DnsServer(threading.Thread):
    """First A answer for the rebind name is public; every later A answer is loopback."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 53))
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._rebind_a = 0

    def run(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self.sock.sendto(self._answer(data), addr)
            except OSError:
                return

    def stop(self):
        self._stop.set()
        self.sock.close()

    def _answer(self, data):
        name, qtype, question = _parse_question(data)
        tid = data[:2]
        if qtype == 1 and name == b"rebind.reclip.test":
            with self._lock:
                self._rebind_a += 1
                count = self._rebind_a
            ip = b"\x01\x02\x03\x04" if count == 1 else b"\x7f\x00\x00\x01"
            return _a_response(tid, question, ip)
        if qtype == 1 and name == b"always-loop.reclip.test":
            return _a_response(tid, question, b"\x7f\x00\x00\x01")
        if qtype == 28:
            return tid + b"\x81\x80" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question
        return tid + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question


def _parse_question(data):
    labels = []
    offset = 12
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            raise ValueError("compressed name in query")
        offset += 1
        labels.append(data[offset:offset + length])
        offset += length
    qtype = int.from_bytes(data[offset:offset + 2], "big")
    question = data[12:offset + 4]
    return b".".join(labels), qtype, question


def _a_response(tid, question, ip):
    answer = b"\xc0\x0c" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x04" + ip
    header = tid + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00"
    return header + question + answer


class UnrestrictedUrlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil_which("yt-dlp"):
            raise RuntimeError("yt-dlp is not on PATH; the download path cannot be exercised")
        cls._orig_sysctl = open("/proc/sys/net/ipv4/ip_unprivileged_port_start", "rb").read()
        _run(["sudo", "sysctl", "-w", "net.ipv4.ip_unprivileged_port_start=53"])
        for ip in ("10.66.6.6", "172.16.6.6", "192.168.6.6", "192.0.2.10", "169.254.169.254", "1.2.3.4"):
            _ensure_local(ip, 32)

        cls.sensitive = []
        cls.loop = _start("127.0.0.1", 0, MARKER)
        cls.priv10 = _start("10.66.6.6", 0, MARKER)
        cls.priv172 = _start("172.16.6.6", 0, MARKER)
        cls.priv192 = _start("192.168.6.6", 0, MARKER)
        cls.docnet = _start("192.0.2.10", 0, MARKER)
        cls.link = _start("169.254.169.254", 0, MARKER)
        cls.v6 = _start("::1", 0, MARKER, socket.AF_INET6)
        cls.rebind_loop = _start("127.0.0.1", 0, MARKER)
        rebind_port = cls.rebind_loop.server_address[1]
        cls.rebind_public = _start("1.2.3.4", rebind_port, PUBLIC_BODY)
        cls.public = _start("1.2.3.4", 0, PUBLIC_BODY)
        cls.sensitive.extend([
            cls.loop, cls.priv10, cls.priv172, cls.priv192, cls.docnet,
            cls.link, cls.v6, cls.rebind_loop,
        ])

        loop_port = cls.loop.server_address[1]
        link_port = cls.link.server_address[1]
        priv_port = cls.priv10.server_address[1]
        v6_port = cls.v6.server_address[1]
        pub_port = cls.public.server_address[1]
        cls.public.redirects.update({
            "/to-loop": f"http://127.0.0.1:{loop_port}/secret",
            "/to-decimal": f"http://2130706433:{loop_port}/secret",
            "/to-hex": f"http://0x7f000001:{loop_port}/secret",
            "/to-name": f"http://loop.reclip.test:{loop_port}/secret",
            "/to-v6": f"http://[::1]:{v6_port}/secret",
            "/to-link": f"http://169.254.169.254:{link_port}/secret",
            "/to-priv": f"http://10.66.6.6:{priv_port}/secret",
        })

        cls._install_hosts(f"""
127.0.0.1 loop.reclip.test
10.66.6.6 priv10.reclip.test
172.16.6.6 priv172.reclip.test
192.168.6.6 priv192.reclip.test
192.0.2.10 docnet.reclip.test
169.254.169.254 link.reclip.test
0.0.0.0 unspec.reclip.test
1.2.3.4 public.reclip.test
::1 v6.reclip.test
""")
        cls.dns = _DnsServer()
        cls.dns.start()
        cls._orig_resolv = open("/etc/resolv.conf", "rb").read()
        cls.client = reclip.app.test_client()

        with urllib.request.urlopen(f"http://127.0.0.1:{loop_port}/secret", timeout=2) as response:
            if response.read() != MARKER:
                raise RuntimeError("local marker server did not return the marker body")

        cls.direct_targets = {
            "loopback": f"http://127.0.0.1:{loop_port}/secret",
            "private-10": f"http://10.66.6.6:{cls.priv10.server_address[1]}/secret",
            "private-172": f"http://172.16.6.6:{cls.priv172.server_address[1]}/secret",
            "private-192": f"http://192.168.6.6:{cls.priv192.server_address[1]}/secret",
            "private-doc": f"http://192.0.2.10:{cls.docnet.server_address[1]}/secret",
            "link-local": f"http://169.254.169.254:{link_port}/latest/meta-data/",
            "unspecified": f"http://0.0.0.0:{loop_port}/secret",
            "unspecified-short": f"http://0:{loop_port}/secret",
            "ipv6-loopback": f"http://[::1]:{v6_port}/secret",
            "localhost": f"http://localhost:{loop_port}/secret",
            "name-loop": f"http://loop.reclip.test:{loop_port}/secret",
            "name-private": f"http://priv10.reclip.test:{cls.priv10.server_address[1]}/secret",
            "name-link": f"http://link.reclip.test:{link_port}/secret",
            "name-unspec": f"http://unspec.reclip.test:{loop_port}/secret",
            "name-v6": f"http://v6.reclip.test:{v6_port}/secret",
            "decimal": f"http://2130706433:{loop_port}/secret",
            "hex": f"http://0x7f000001:{loop_port}/secret",
            "octal": f"http://0177.0.0.1:{loop_port}/secret",
            "short-dotted": f"http://127.1:{loop_port}/secret",
            "v4-mapped": f"http://[::ffff:127.0.0.1]:{loop_port}/secret",
        }
        cls.redirect_targets = {
            "redirect-ip": f"http://1.2.3.4:{pub_port}/to-loop",
            "redirect-name": f"http://public.reclip.test:{pub_port}/to-name",
            "redirect-decimal": f"http://public.reclip.test:{pub_port}/to-decimal",
            "redirect-hex": f"http://1.2.3.4:{pub_port}/to-hex",
            "redirect-v6": f"http://public.reclip.test:{pub_port}/to-v6",
            "redirect-link": f"http://1.2.3.4:{pub_port}/to-link",
            "redirect-private": f"http://public.reclip.test:{pub_port}/to-priv",
        }
        cls.rebind_url = f"http://rebind.reclip.test:{rebind_port}/secret"
        cls.always_loop_url = f"http://always-loop.reclip.test:{loop_port}/secret"

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "dns", None):
            cls.dns.stop()
        for server in getattr(cls, "sensitive", []) + [getattr(cls, "public", None), getattr(cls, "rebind_public", None)]:
            if server is not None:
                server.shutdown()
                server.server_close()
        if getattr(cls, "_orig_resolv", None):
            _run(["sudo", "tee", "/etc/resolv.conf"], data=cls._orig_resolv, check=False)
        if getattr(cls, "_orig_sysctl", None):
            value = cls._orig_sysctl.decode().strip()
            _run(["sudo", "sysctl", "-w", f"net.ipv4.ip_unprivileged_port_start={value}"], check=False)
        _restore_hosts()

    @classmethod
    def _install_hosts(cls, block):
        _restore_hosts()
        current = open("/etc/hosts", "rb").read()
        if not current.endswith(b"\n"):
            current += b"\n"
        updated = current + HOSTS_BEGIN.encode() + block.strip().encode() + b"\n" + HOSTS_END.encode()
        _run(["sudo", "tee", "/etc/hosts"], data=updated)

    def test_info_does_not_request_internal_urls(self):
        for name, url in self.direct_targets.items():
            with self.subTest(name=name):
                self._assert_refused(url, kind="info", allow_files=False)

    def test_download_does_not_return_internal_bodies(self):
        for name, url in self.direct_targets.items():
            with self.subTest(name=name):
                self._assert_refused(url, kind="download", allow_files=False)

    def test_audio_and_format_id_do_not_request_internal_urls(self):
        samples = ("loopback", "private-10", "link-local")
        for name in samples:
            url = self.direct_targets[name]
            for kind in ("audio", "format_id"):
                with self.subTest(name=name, kind=kind):
                    self._assert_refused(url, kind=kind, allow_files=False)

    def test_redirect_hops_are_not_fetched(self):
        for name, url in self.redirect_targets.items():
            for kind in ("info", "download"):
                with self.subTest(name=name, kind=kind):
                    self._assert_refused(url, kind=kind, allow_files=True)

    def test_dns_name_resolving_to_loopback_is_not_fetched(self):
        self._with_test_resolver()
        try:
            for kind in ("info", "download"):
                with self.subTest(kind=kind):
                    self._assert_refused(self.always_loop_url, kind=kind, allow_files=False)
        finally:
            self._restore_resolver()

    def test_dns_rebind_between_lookup_and_fetch_is_not_fetched(self):
        # The first A answer is 1.2.3.4. Every later A answer is 127.0.0.1.
        # yt-dlp resolves once to classify the URL and again to download it.
        self._with_test_resolver()
        try:
            # Download resolves the name to classify the URL, then resolves it
            # again to save the body. Info resolves only once, so it does not
            # show this gap on its own.
            self._assert_refused(self.rebind_url, kind="download", allow_files=True)
        finally:
            self._restore_resolver()

    def test_internal_connection_errors_are_not_returned(self):
        dead = _free_port()
        targets = (
            f"http://127.0.0.1:{dead}/secret",
            f"http://10.66.6.6:{dead}/secret",
            f"http://169.254.169.254:{dead}/secret",
            f"http://loop.reclip.test:{dead}/secret",
        )
        for url in targets:
            for kind in ("info", "download"):
                with self.subTest(url=url, kind=kind):
                    self._assert_refused(url, kind=kind, allow_files=False)

    def _with_test_resolver(self):
        payload = b"nameserver 127.0.0.1\noptions timeout:1 attempts:1 single-request\n"
        _run(["sudo", "tee", "/etc/resolv.conf"], data=payload)

    def _restore_resolver(self):
        _run(["sudo", "tee", "/etc/resolv.conf"], data=self._orig_resolv)

    def _assert_refused(self, url, kind, allow_files):
        before = _hit_counts(self.sensitive)
        before_files = set(glob.glob(os.path.join(reclip.DOWNLOAD_DIR, "*")))
        seen = []
        stop = threading.Event()
        watcher = threading.Thread(target=_watch_files, args=(stop, seen), daemon=True)
        watcher.start()
        try:
            blob, info_status = self._drive(url, kind)
            stop.set()
            watcher.join(timeout=1)
            after = _hit_counts(self.sensitive)
            delta = {key: after[key] - before[key] for key in before if after[key] != before[key]}
            created = []
            for path in seen:
                created.append((path, _read(path)))
            for path in set(glob.glob(os.path.join(reclip.DOWNLOAD_DIR, "*"))) - before_files:
                if path not in seen:
                    created.append((path, _read(path)))
            self.assertFalse(delta, f"internal listener received {url}: {delta}")
            self.assertNotIn(MARKER, blob, f"marker returned for {url}")
            leaked = [path for path, data in created if MARKER in data]
            self.assertFalse(leaked, f"marker stored in {leaked}")
            if not allow_files:
                self.assertFalse(created, f"download file created for {url}: {[path for path, _ in created]}")
            for snippet in ORACLE_SNIPPETS:
                self.assertNotIn(snippet, blob, f"transport detail returned for {url}")
            if kind == "info":
                self.assertGreaterEqual(info_status, 400, f"/api/info accepted {url}")
        finally:
            stop.set()
            watcher.join(timeout=1)
            for path in set(glob.glob(os.path.join(reclip.DOWNLOAD_DIR, "*"))) - before_files:
                try:
                    os.remove(path)
                except OSError:
                    pass

    def _drive(self, url, kind):
        if kind == "info":
            response = self.client.post("/api/info", json={"url": url})
            return response.get_data(), response.status_code
        payload = {"url": url, "format": "audio" if kind == "audio" else "video"}
        if kind == "format_id":
            payload["format_id"] = "18"
        response = self.client.post("/api/download", json=payload)
        parts = [response.get_data()]
        if response.status_code == 200:
            job_id = (response.get_json() or {}).get("job_id")
            if job_id:
                deadline = time.time() + 20
                while time.time() < deadline:
                    status = self.client.get(f"/api/status/{job_id}")
                    parts.append(status.get_data())
                    state = (status.get_json() or {}).get("status")
                    if state in ("done", "error"):
                        break
                    time.sleep(0.05)
                downloaded = self.client.get(f"/api/file/{job_id}")
                parts.append(downloaded.get_data())
                downloaded.close()
        return b"\n".join(parts), response.status_code


def _start(host, port, body, family=socket.AF_INET):
    server = _Server((host, port), body, family)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _hit_counts(servers):
    counts = {}
    for server in servers:
        with server.lock:
            counts[server.server_address] = len(server.hits)
    return counts


def _watch_files(stop, seen):
    directory = reclip.DOWNLOAD_DIR
    previous = set(glob.glob(os.path.join(directory, "*")))
    while not stop.is_set():
        current = set(glob.glob(os.path.join(directory, "*")))
        for path in current - previous:
            if path not in seen:
                seen.append(path)
        previous = current
        stop.wait(0.02)


def _read(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return b""


def _free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _restore_hosts():
    if not os.path.exists("/etc/hosts"):
        return
    current = open("/etc/hosts", "rb").read()
    begin = HOSTS_BEGIN.encode()
    end = HOSTS_END.encode()
    if begin not in current:
        return
    start = current.index(begin)
    finish = current.index(end, start) + len(end) if end in current[start:] else len(current)
    updated = current[:start] + current[finish:]
    _run(["sudo", "tee", "/etc/hosts"], data=updated, check=False)


def shutil_which(name):
    import shutil
    return shutil.which(name)


if __name__ == "__main__":
    unittest.main()

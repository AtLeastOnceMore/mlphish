"""Локальный тест краулера (без интернета): python -m unittest test_crawler -v"""
import csv, json, subprocess, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from safety import ip_is_public

PAGES = {
    "/login": b"<html><head><title>Sign in</title><meta name=description content='verify your account'></head>"
              b"<body><label>Password</label><input type=password placeholder='Your password'>"
              b"<button>Log in</button><p>Urgent: account suspended</p></body></html>",
    "/plain": b"<html><title>News</title><body>Weather today is sunny</body></html>",
    "/js": b"<html><title>x</title><body><script>document.body.innerText='rendered by js';"
           b"var i=document.createElement('input');i.type='password';document.body.appendChild(i)</script></body></html>",
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        if self.path == "/download":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", "attachment; filename=a.exe")
            self.end_headers(); self.wfile.write(b"MZ" * 100); return
        if self.path == "/redir":
            self.send_response(302); self.send_header("Location", "/login"); self.end_headers(); return
        body = PAGES.get(self.path)
        if body is None:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def run_crawl(self, paths, allow_private):
        d = Path(tempfile.mkdtemp())
        with open(d / "in.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["id", "url", "label", "timestamp"])
            for i, p in enumerate(paths):
                w.writerow([f"t{i}", f"http://127.0.0.1:{self.port}{p}", 1, "2026-01-01T00:00:00+00:00"])
        cmd = [sys.executable, "crawl.py", "--input", str(d / "in.csv"), "--out", str(d / "o.jsonl"),
               "--n-phish", "50", "--n-legit", "0", "--concurrency", "2", "--per-host-delay", "0", "--timeout", "8",
               "--settle-ms", "300"] + (["--allow-private"] if allow_private else [])
        subprocess.run(cmd, check=True, capture_output=True, timeout=120)
        return {json.loads(l)["url"].rsplit("/", 1)[-1]: json.loads(l) for l in (d / "o.jsonl").read_text(encoding="utf-8").splitlines()}

    def test_guard_blocks_private_by_default(self):
        r = self.run_crawl(["/login"], allow_private=False)
        self.assertFalse(r["login"]["ok"])
        self.assertTrue(r["login"]["error"].startswith("guard:"))

    def test_extraction_and_flags(self):
        r = self.run_crawl(["/login", "/plain", "/js", "/download", "/redir", "/missing"], allow_private=True)
        self.assertTrue(r["login"]["ok"] and r["login"]["has_sensitive_field"])
        self.assertIn("Sign in", r["login"]["text"]); self.assertIn("Your password", r["login"]["text"])
        self.assertFalse(r["plain"]["has_sensitive_field"])
        self.assertIn("rendered by js", r["js"]["text"])            # JS-рендер учтён
        self.assertTrue(r["js"]["has_sensitive_field"])
        self.assertTrue(r["download"]["download_attempt"]); self.assertEqual(r["download"]["text"], "")
        self.assertEqual(r["redir"]["redirects"], 1); self.assertTrue(r["redir"]["has_sensitive_field"])
        self.assertEqual(r["missing"]["status"], 404)

    def test_ip_classification(self):
        for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "::1", "fe80::1", "0.0.0.0"]:
            self.assertFalse(ip_is_public(ip), ip)
        for ip in ["8.8.8.8", "1.1.1.1"]:
            self.assertTrue(ip_is_public(ip), ip)


if __name__ == "__main__":
    unittest.main()

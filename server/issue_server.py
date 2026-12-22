#!/usr/bin/env python3
# My Love 去广告问题接收端：只追加写单独文件，不公开下载。
# POST /report  JSON <=64KB，每 IP 每小时 <=10 次；GET 仅 /health。
import json, os, threading, time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, HTTPServer
try:
    from http.server import ThreadingHTTPServer  # Python 3.7+
except ImportError:  # ECS Python 3.6.8 无 ThreadingHTTPServer，兼容写法
    import socketserver
    class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
        daemon_threads = True

ISSUE_FILE = os.environ.get("ML_ISSUE_FILE", "/opt/mylove-issues/issues.jsonl")
PORT = int(os.environ.get("ML_ISSUE_PORT", "8789"))
MAX_BYTES = 65536
hits = defaultdict(deque)
write_lock = threading.Lock()  # v2.9 回执编号串行分配，防并发重号

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj,separators=(',',':')).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"ok": False})  # 问题文件永不公开下载
    def do_POST(self):
        if self.path != "/report":
            return self._send(404, {"ok": False})
        ip = self.client_address[0]
        now = time.time()
        q = hits[ip]
        while q and q[0] < now - 3600:
            q.popleft()
        if len(q) >= 10:
            return self._send(429, {"ok": False, "error": "rate limited"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_BYTES:
            return self._send(413, {"ok": False, "error": "size"})
        raw = self.rfile.read(n)
        try:
            data = json.loads(raw)
            assert isinstance(data, dict) and data.get("app") == "mylove-adblock"
            assert isinstance(data.get("diag"), dict)
        except Exception:
            return self._send(400, {"ok": False, "error": "bad json"})
        q.append(now)
        # v2.9 回执编号：ML-日期-当日序号，按文件已有同日记录计数，
        # 锁内计数+写入原子完成；旧记录无 receipt 字段不影响计数口径
        # （序号可能与旧记录总数不一致，只保证新编号不重复）。
        with write_lock:
            day = time.strftime("%Y%m%d", time.localtime(now))
            seq = 1
            try:
                with open(ISSUE_FILE, "rb") as f:
                    for line in f:
                        if ('"receipt": "ML-' + day + '-').encode() in line or \
                           ('"receipt":"ML-' + day + '-').encode() in line:
                            seq += 1
            except OSError:
                pass
            receipt = "ML-%s-%04d" % (day, seq)
            rec = {"received_at": int(now), "ip": ip, "receipt": receipt,
                   "report": data}
            os.makedirs(os.path.dirname(ISSUE_FILE), exist_ok=True)
            fd = os.open(ISSUE_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode())
            finally:
                os.close(fd)
            try:
                os.chmod(ISSUE_FILE, 0o600)
            except OSError:
                pass
        self._send(200, {"ok": True, "receipt": receipt})
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()

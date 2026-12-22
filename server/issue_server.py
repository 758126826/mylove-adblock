#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""My Love 去广告问题接收端（v3.1 加固 P1-13/P1-14）。

POST /report JSON <=64KB，每 IP 每小时 <=10 次；GET 仅 /health。
加固点：
- 限流前置：所有 POST（含路径错误/JSON 无效/超限）在校验前先计数，
  无效请求同样限流，防刷爆 CPU/磁盘。
- IP 计数定期清理：过期窗口与空队列及时删除，字典设上限防内存膨胀。
- 回执序号内存计数：启动时扫描当月文件恢复当日最大序号，之后
  内存递增，不再每请求全文件扫描持锁。
- 按月轮转：issues-YYYYMM.jsonl；90 天自动清理过期月文件，
  旧版单文件 issues.jsonl 启动时与每日 prune 超 90 天记录。
- 隐私：记录含来源 IP 与接收时间（防滥用/查回执用），保留 90 天
  自动删除；问题文件 600、目录 700，永不公开下载。
- 降权运行：部署脚本建专用系统用户 mylove-issues 并以该用户运行
  （见 deploy_issue_server.sh），本进程不需 root。
兼容 Python 3.6（ECS 实测无 ThreadingHTTPServer）。
"""
import glob
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, HTTPServer
try:
    from http.server import ThreadingHTTPServer  # Python 3.7+
except ImportError:  # ECS Python 3.6.8 无 ThreadingHTTPServer，兼容写法
    import socketserver

    class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
        daemon_threads = True

ISSUE_DIR = os.environ.get("ML_ISSUE_DIR", "/opt/mylove-issues")
LEGACY_FILE = os.environ.get("ML_ISSUE_FILE",
                             os.path.join(ISSUE_DIR, "issues.jsonl"))
PORT = int(os.environ.get("ML_ISSUE_PORT", "8789"))
MAX_BYTES = 65536
RATE_LIMIT = 10            # 每 IP 每小时
RATE_WINDOW = 3600
RETENTION_DAYS = 90
MAX_TRACKED_IPS = 10000    # 计数表上限，超限先清理过期再拒新 IP 计数膨胀

hits = defaultdict(deque)
hits_lock = threading.Lock()
write_lock = threading.Lock()  # 回执序号分配+写入串行，防并发重号
seq_state = {"day": "", "seq": 0}
last_rate_cleanup = [0.0]
last_retention_cleanup = [0.0]


def month_file(ts):
    return os.path.join(ISSUE_DIR,
                        "issues-%s.jsonl" % time.strftime("%Y%m",
                                                          time.localtime(ts)))


def rate_limited(ip, now):
    """限流判定并计数（所有 POST 都走这里，含无效请求）。"""
    with hits_lock:
        # 定期清理：过期窗口与空队列，防 IP 计数永不清理内存膨胀
        if now - last_rate_cleanup[0] > 300:
            last_rate_cleanup[0] = now
            for k in list(hits.keys()):
                q = hits[k]
                while q and q[0] < now - RATE_WINDOW:
                    q.popleft()
                if not q:
                    del hits[k]
        q = hits[ip]
        while q and q[0] < now - RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        if len(hits) > MAX_TRACKED_IPS and not q:
            return True  # 计数表已满且为新 IP：拒绝，防分布式刷爆内存
        q.append(now)
        return False


def recover_seq(day):
    """启动/跨天时从当月文件（及旧单文件）恢复当日最大序号。"""
    seq = 0
    pat = re.compile(r'"receipt":\s*"ML-%s-(\d+)"' % day)
    for path in [month_file(time.time()), LEGACY_FILE]:
        try:
            with open(path, "rb") as f:
                for line in f:
                    m = pat.search(line.decode("utf-8", "ignore"))
                    if m:
                        seq = max(seq, int(m.group(1)))
        except OSError:
            pass
    return seq


def next_receipt(now):
    """内存计数分配回执（调用方持 write_lock）。"""
    day = time.strftime("%Y%m%d", time.localtime(now))
    if seq_state["day"] != day:
        seq_state["day"] = day
        seq_state["seq"] = recover_seq(day)
    seq_state["seq"] += 1
    return "ML-%s-%04d" % (day, seq_state["seq"])


def cleanup_old(now):
    """90 天自动清理：删过期月文件，prune 旧单文件超期记录。"""
    cutoff = now - RETENTION_DAYS * 86400
    for path in glob.glob(os.path.join(ISSUE_DIR, "issues-*.jsonl")):
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
        except OSError:
            pass
    # 旧版单文件：重写保留 90 天内记录（持写锁调用）
    try:
        if not os.path.isfile(LEGACY_FILE):
            return
        kept = []
        dropped = False
        with open(LEGACY_FILE, "rb") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    if int(rec.get("received_at", 0)) < cutoff:
                        dropped = True
                        continue
                except Exception:
                    dropped = True
                    continue
                kept.append(line)
        if dropped:
            tmp = LEGACY_FILE + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                for line in kept:
                    os.write(fd, line)
            finally:
                os.close(fd)
            os.rename(tmp, LEGACY_FILE)
            os.chmod(LEGACY_FILE, 0o600)
    except OSError:
        pass


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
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
        ip = self.client_address[0]
        now = time.time()
        # 限流前置：路径/大小/JSON 校验之前先计数，无效请求也限流
        if rate_limited(ip, now):
            return self._send(429, {"ok": False, "error": "rate limited"})
        if self.path != "/report":
            return self._send(404, {"ok": False})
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
        with write_lock:
            receipt = next_receipt(now)
            rec = {"received_at": int(now), "ip": ip, "receipt": receipt,
                   "report": data}
            os.makedirs(ISSUE_DIR, exist_ok=True)
            path = month_file(now)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(rec, ensure_ascii=False)
                              + "\n").encode())
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            # 每日顺带清理一次（跨天首个请求触发）
            if now - last_retention_cleanup[0] > 86400:
                last_retention_cleanup[0] = now
                cleanup_old(now)
        self._send(200, {"ok": True, "receipt": receipt})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    os.makedirs(ISSUE_DIR, exist_ok=True)
    with write_lock:
        cleanup_old(time.time())
        day = time.strftime("%Y%m%d")
        seq_state["day"] = day
        seq_state["seq"] = recover_seq(day)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()

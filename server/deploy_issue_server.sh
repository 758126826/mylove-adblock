#!/bin/bash
# 在 ECS 上运行：部署问题接收端到 /opt/mylove-issues（独立目录，
# 不动 tunnel/编年/My Love 下载页/云规则静态站）。
# 前置：阿里云安全组需放行 TCP 8789 入方向（仅此端口）。
set -e
cd "$(dirname "$0")"
mkdir -p /opt/mylove-issues
cp -f issue_server.py /opt/mylove-issues/
touch /opt/mylove-issues/issues.jsonl
chmod 700 /opt/mylove-issues
chmod 600 /opt/mylove-issues/issues.jsonl
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/mylove-issues.service <<'EOF'
[Unit]
Description=My Love adblock issue receiver
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/mylove-issues/issue_server.py
Restart=always
RestartSec=3
User=root
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable mylove-issues
  systemctl restart mylove-issues  # v2.9: 已在运行也要重启加载新代码（回执编号）
else
  pkill -f issue_server.py 2>/dev/null || true
  nohup python3 /opt/mylove-issues/issue_server.py >/opt/mylove-issues/server.log 2>&1 &
fi
sleep 1
curl -s http://127.0.0.1:8789/health; echo
echo "问题文件: /opt/mylove-issues/issues.jsonl（权限 600，不公开下载）"
echo "提醒：安全组放行 TCP 8789 后手机才能上传"

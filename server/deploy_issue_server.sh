#!/bin/bash
# 在 ECS 上运行：部署问题接收端到 /opt/mylove-issues（独立目录，
# 不动 tunnel/编年/My Love 下载页/云规则静态站）。
# 前置：阿里云安全组需放行 TCP 8789 入方向（仅此端口）。
# v3.1 降权：专用系统用户 mylove-issues 运行，不再 root；
# 问题文件按月轮转 issues-YYYYMM.jsonl，90 天自动清理，
# 记录含来源 IP（防滥用），保留期与隐私说明见模块说明.txt。
set -e
cd "$(dirname "$0")"
# 专用降权用户（无登录 shell、无家目录）
if ! id mylove-issues >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin mylove-issues 2>/dev/null \
    || useradd -r -M -s /sbin/nologin mylove-issues
fi
mkdir -p /opt/mylove-issues
cp -f issue_server.py /opt/mylove-issues/
touch /opt/mylove-issues/issues.jsonl
chown -R mylove-issues:mylove-issues /opt/mylove-issues
chmod 700 /opt/mylove-issues
chmod 600 /opt/mylove-issues/issues.jsonl
chmod 644 /opt/mylove-issues/issue_server.py
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/mylove-issues.service <<'UNIT'
[Unit]
Description=My Love adblock issue receiver
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/mylove-issues/issue_server.py
Restart=always
RestartSec=3
User=mylove-issues
Group=mylove-issues
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/opt/mylove-issues
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable mylove-issues
  systemctl restart mylove-issues
else
  pkill -f issue_server.py 2>/dev/null || true
  if command -v runuser >/dev/null 2>&1; then
    nohup runuser -u mylove-issues -- python3 /opt/mylove-issues/issue_server.py >/opt/mylove-issues/server.log 2>&1 &
  else
    nohup su -s /bin/sh mylove-issues -c "python3 /opt/mylove-issues/issue_server.py" >/opt/mylove-issues/server.log 2>&1 &
  fi
fi
sleep 1
curl -s http://127.0.0.1:8789/health; echo
echo "问题文件: /opt/mylove-issues/issues-YYYYMM.jsonl（权限 600，不公开下载，90天自动清理）"
echo "运行用户: mylove-issues（降权，非 root）"
echo "提醒：安全组放行 TCP 8789 后手机才能上传"

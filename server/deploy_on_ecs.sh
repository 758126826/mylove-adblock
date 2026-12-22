#!/bin/bash
# 在 ECS 上运行（阿里云 Workbench）：把 mylove-hosts 静态规则部署到
# 现有 80 端口静态站根目录下，不重启任何服务、不动 tunnel/编年/My Love。
set -e
cd "$(dirname "$0")"
# 定位静态站根目录：含 mylove/privacy.html 的目录
ROOT=""
for d in /var/www/html /var/www /srv/www /opt/chronicle /opt/www /root/www; do
    if [ -f "$d/mylove/privacy.html" ]; then ROOT="$d"; break; fi
done
if [ -z "$ROOT" ]; then
    FOUND=$(find /var /srv /opt /root -maxdepth 4 -path '*/mylove/privacy.html' 2>/dev/null | head -n 1)
    [ -n "$FOUND" ] && ROOT=$(dirname "$(dirname "$FOUND")")
fi
if [ -z "$ROOT" ]; then
    echo "未找到静态站根目录（含 mylove/privacy.html），请手动指定：" >&2
    echo "  ROOT=/path/to/site-root bash deploy_on_ecs.sh" >&2
    [ -n "$ROOT_OVERRIDE" ] && ROOT="$ROOT_OVERRIDE" || exit 1
fi
[ -n "$ROOT_OVERRIDE" ] && ROOT="$ROOT_OVERRIDE"
echo "静态站根目录: $ROOT"
mkdir -p "$ROOT/mylove-hosts"
cp -f mylove-hosts/rules.txt mylove-hosts/rules.txt.gz mylove-hosts/manifest.json "$ROOT/mylove-hosts/"
chmod 644 "$ROOT/mylove-hosts/"*
echo "已部署，本地验证："
curl -s -o /dev/null -w 'manifest.json %{http_code}\n' http://127.0.0.1/mylove-hosts/manifest.json
curl -s -o /dev/null -w 'rules.txt.gz %{http_code}\n' http://127.0.0.1/mylove-hosts/rules.txt.gz
curl -s http://127.0.0.1/mylove-hosts/manifest.json
echo "公网地址: http://121.43.61.114/mylove-hosts/manifest.json"

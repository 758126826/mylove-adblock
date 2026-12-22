#!/bin/bash
# 在服务器上运行：把 mylove-hosts 静态规则部署到现有 80 端口静态站
# 根目录下，不重启任何服务、不改动其它站点文件。
set -e
cd "$(dirname "$0")"
# 定位静态站根目录：优先 ROOT_OVERRIDE，其次已有 mylove-hosts 的目录
ROOT="${ROOT_OVERRIDE:-}"
if [ -z "$ROOT" ]; then
    for d in /var/www/html /var/www /srv/www /opt/www /root/www; do
        if [ -f "$d/mylove-hosts/manifest.json" ] || [ -f "$d/index.html" ]; then ROOT="$d"; break; fi
    done
fi
if [ -z "$ROOT" ]; then
    echo "未找到静态站根目录，请手动指定：" >&2
    echo "  ROOT_OVERRIDE=/path/to/site-root bash deploy_on_ecs.sh" >&2
    exit 1
fi
echo "静态站根目录: $ROOT"
mkdir -p "$ROOT/mylove-hosts"
cp -f mylove-hosts/rules.txt mylove-hosts/rules.txt.gz mylove-hosts/manifest.json mylove-hosts/manifest.json.sig mylove-hosts/rules-light.txt mylove-hosts/rules-light.txt.gz mylove-hosts/manifest-light.json mylove-hosts/manifest-light.json.sig mylove-hosts/update.json mylove-hosts/changelog.txt mylove-hosts/NOTICE "$ROOT/mylove-hosts/"
cp -f mylove-hosts/mylove-adblock-*.zip "$ROOT/mylove-hosts/" 2>/dev/null || true
chmod 644 "$ROOT/mylove-hosts/"*
echo "已部署，本地验证："
curl -s -o /dev/null -w 'manifest.json %{http_code}\n' http://127.0.0.1/mylove-hosts/manifest.json
curl -s -o /dev/null -w 'rules.txt.gz %{http_code}\n' http://127.0.0.1/mylove-hosts/rules.txt.gz
curl -s -o /dev/null -w 'manifest.json.sig %{http_code}\n' http://127.0.0.1/mylove-hosts/manifest.json.sig
curl -s http://127.0.0.1/mylove-hosts/manifest.json
curl -s -o /dev/null -w 'manifest-light.json %{http_code}\n' http://127.0.0.1/mylove-hosts/manifest-light.json
curl -s http://127.0.0.1/mylove-hosts/manifest-light.json
curl -s http://127.0.0.1/mylove-hosts/update.json
echo "公网地址: http://121.43.61.114/mylove-hosts/manifest.json"

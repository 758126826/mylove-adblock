#!/bin/bash
# 在服务器上运行：把 mylove-hosts 静态规则部署到现有 80 端口静态站
# 根目录下，不重启任何服务、不改动其它站点文件。
# v3.1：部署前校验——清单/签名/规则包齐全且 sha256 与清单一致；
# update.json 的 zipUrl 若指向本机 HTTP 则本地 zip 必须存在，
# 若指向 GitHub HTTPS（v3.1 起模块更新通道）则本地 zip 仅作
# 手动镜像，缺失只警告不阻断（发布前须确认 Release 资产已上传）。
set -e
cd "$(dirname "$0")"
# ---- 部署前校验（P1-16：防从仓库重部署缺包/坏包）----
for f in mylove-hosts/rules.txt mylove-hosts/rules.txt.gz \
         mylove-hosts/manifest.json mylove-hosts/manifest.json.sig \
         mylove-hosts/rules-light.txt mylove-hosts/rules-light.txt.gz \
         mylove-hosts/manifest-light.json mylove-hosts/manifest-light.json.sig \
         mylove-hosts/update.json mylove-hosts/changelog.txt \
         mylove-hosts/NOTICE; do
    [ -s "$f" ] || { echo "错误：部署文件缺失或为空 $f" >&2; exit 1; }
done
for pair in "manifest.json rules.txt.gz" "manifest-light.json rules-light.txt.gz"; do
    set -- $pair
    want=$(grep -o '"sha256"[[:space:]]*:[[:space:]]*"[0-9a-f]*"' "mylove-hosts/$1" | grep -o '[0-9a-f]\{64\}')
    got=$(sha256sum "mylove-hosts/$2" | awk '{print $1}')
    [ "$want" = "$got" ] || { echo "错误：$2 sha256 与 $1 不符，拒绝部署" >&2; exit 1; }
done
zip_url=$(grep -o '"zipUrl"[[:space:]]*:[[:space:]]*"[^"]*"' mylove-hosts/update.json | sed 's/.*: *"//; s/"$//')
zip_name=$(basename "$zip_url")
case "$zip_url" in
    https://github.com/*)
        if [ -s "mylove-hosts/$zip_name" ]; then
            echo "本地镜像 zip 存在：$zip_name（手动下载用）"
        else
            echo "警告：本地无镜像 zip $zip_name；模块更新走 GitHub HTTPS，部署前请确认 Release 资产已上传：$zip_url" >&2
        fi
        ;;
    http://121.43.61.114/*)
        [ -s "mylove-hosts/$zip_name" ] || { echo "错误：update.json zipUrl 指向本机但 $zip_name 不存在，拒绝部署（旧版会下载到 404）" >&2; exit 1; }
        ;;
    *)
        echo "警告：zipUrl 非预期地址 $zip_url，请人工确认" >&2
        ;;
esac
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
echo "说明：ECS update.json 已指向 GitHub HTTPS zip，旧版模块经此通道更新到 v3.1 后改走 GitHub；ECS 仅作规则清单与手动镜像。"

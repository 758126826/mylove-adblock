#!/bin/sh
# My Love 去广告打包：显式白名单 + 出包校验，防手工打包漏文件/混入
# 非运行时文档（如对比文档.txt 已移出 module/，永不进包）。
# 用法：sh pack.sh [输出zip路径]（默认 ~/workspace/your_files/MyLove-去广告-<version>.zip）
set -e
cd "$(dirname "$0")"

version=$(grep -E '^version=' module/module.prop | cut -d= -f2)
code=$(grep -E '^versionCode=' module/module.prop | cut -d= -f2)
case "$version" in v[0-9]*) ;; *) echo "错误：module.prop version 异常：$version" >&2; exit 1 ;; esac
case "$code" in ''|*[!0-9]*) echo "错误：versionCode 异常：$code" >&2; exit 1 ;; esac
grep -q "My Love 去广告 $version" module/customize.sh || {
    echo "错误：customize.sh 版本与 module.prop 不一致" >&2; exit 1; }
# P0-1：模块更新通道必须 HTTPS，未签名 HTTP 更新包禁止出包
grep -q '^updateJson=https://' module/module.prop || {
    echo "错误：module.prop updateJson 不是 HTTPS，拒绝出包" >&2; exit 1; }
[ -x module/young_hosts ] || { echo "错误：缺 module/young_hosts，先跑 build.sh" >&2; exit 1; }
if command -v file >/dev/null 2>&1; then
    file module/young_hosts | grep -q 'ARM aarch64' || {
        echo "错误：引擎不是 aarch64，先跑 build.sh" >&2; exit 1; }
fi
# 版本全联动：prop/customize/adclean.version/engine 不一致拒绝出包
[ ! -f module/说明.txt ] || { echo "错误：说明.txt 已删，不应再进包" >&2; exit 1; }
grep -q "android:versionName=\"${version#v}\"" src/adclean/AndroidManifest.xml || {
    echo "错误：adclean versionName 与 module.prop $version 不一致，拒绝出包" >&2; exit 1; }
# v3.39 版本号单一来源：module.prop 是唯一来源，adclean versionCode
# 由模块 versionCode 推导（+277，如 62->339），清单对不上拒绝出包，
# 不再靠人手动改四处
adclean_vc_want=$((code + 277))
grep -q "android:versionCode=\"$adclean_vc_want\"" src/adclean/AndroidManifest.xml || {
    echo "错误：adclean versionCode 应为 $adclean_vc_want（模块 versionCode $code 推导），拒绝出包" >&2; exit 1; }
[ ! -f module/对比文档.txt ] || {
    echo "错误：对比文档.txt 不应放在 module/ 内（会进包）" >&2; exit 1; }

OUT="${1:-$HOME/workspace/your_files/MyLove-去广告-$version.zip}"
mkdir -p "$(dirname "$OUT")"

# GPL 对应源补齐：build.sh + 种子源随 source/ 入包；NOTICE 与仓库根同步
cp NOTICE module/NOTICE
cp build.sh module/source/build.sh
cp data/seed_source.txt module/source/seed_source.txt
cp data/captcha_whitelist.txt module/source/captcha_whitelist.txt
cp data/image_cdn_whitelist.txt module/source/image_cdn_whitelist.txt
cp data/functional_whitelist.txt module/source/functional_whitelist.txt
cp data/pcdn_blacklist.txt module/source/pcdn_blacklist.txt
cp src/adclean/java/com/mylove/adclean/AdCleanService.java module/source/AdCleanService.java
# v3.32 小应用源码树带进包（清单/配置/资源/构建脚本）
mkdir -p module/source/adclean/java/com/mylove/adclean module/source/adclean/res/xml module/source/adclean/res/values
cp src/adclean/AndroidManifest.xml module/source/adclean/AndroidManifest.xml
cp src/adclean/build_apk.sh module/source/adclean/build_apk.sh
cp src/adclean/java/com/mylove/adclean/AdCleanService.java module/source/adclean/java/com/mylove/adclean/AdCleanService.java
cp src/adclean/res/xml/adclean_config.xml module/source/adclean/res/xml/adclean_config.xml
cp src/adclean/res/values/strings.xml module/source/adclean/res/values/strings.xml
# v3.24 包内小应用版本门槛与源码清单同步生成，防写死旧数字
adclean_vc_gen=$(grep -o 'android:versionCode="[0-9]*"' src/adclean/AndroidManifest.xml | grep -o '[0-9]*' | head -n 1)
case "$adclean_vc_gen" in ''|*[!0-9]*)
    echo "错误：读不到 adclean versionCode，拒绝出包" >&2; exit 1 ;;
esac
printf '%s\n' "$adclean_vc_gen" > module/adclean.version
[ "$(tr -d ' \r\n' < module/adclean.version)" = "$adclean_vc_gen" ] || {
    echo "错误：adclean.version 与清单 versionCode 不一致，拒绝出包" >&2; exit 1; }

python3 - "$OUT" <<'PYEOF'
import os, sys, zipfile
out = sys.argv[1]
# 白名单：路径 -> 权限。运行时必需 + 许可证（LICENSE/NOTICE/source）
files = {
    "module.prop": 0o644, "customize.sh": 0o755, "service.sh": 0o755,
"uninstall.sh": 0o755, "ctl.sh": 0o755,
    "update_rules.sh": 0o755, "sources.conf": 0o644,
    "seed_rules.txt": 0o644, "young_hosts": 0o755, "appmeta.dex": 0o644, "adclean.apk": 0o644,
    "adclean.version": 0o644, "skip_rules.json": 0o644,
    "webroot/index.html": 0o644, "webroot/icon.png": 0o644,
    "META-INF/com/google/android/update-binary": 0o755,
    "META-INF/com/google/android/updater-script": 0o644,
    "LICENSE": 0o644, "NOTICE": 0o644,
    "source/engine.c": 0o644, "source/AppMeta.java": 0o644,
    "source/AdCleanService.java": 0o644,
    "source/adclean/AndroidManifest.xml": 0o644,
    "source/adclean/build_apk.sh": 0o755,
    "source/adclean/java/com/mylove/adclean/AdCleanService.java": 0o644,
    "source/adclean/res/xml/adclean_config.xml": 0o644,
    "source/adclean/res/values/strings.xml": 0o644,
    "source/build.sh": 0o755, "source/seed_source.txt": 0o644,
    "source/captcha_whitelist.txt": 0o644,
    "source/image_cdn_whitelist.txt": 0o644,
    "source/functional_whitelist.txt": 0o644,
    "source/pcdn_blacklist.txt": 0o644,
    "source/vendor/ed25519_verify.c": 0o644,
    "source/vendor/ed25519_verify.h": 0o644,
    "source/vendor/LICENSE": 0o644,
    "救砖与春秋测试清单.txt": 0o644,
}
for rel in files:
    if not os.path.isfile(os.path.join("module", rel)):
        sys.exit(f"错误：白名单文件缺失 module/{rel}")
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for rel, mode in sorted(files.items()):
        info = zipfile.ZipInfo(rel)
        info.external_attr = (0o100000 | mode) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(os.path.join("module", rel), "rb") as f:
            z.writestr(info, f.read())
# 出包断言：清单与白名单一致、无对比文档
with zipfile.ZipFile(out) as z:
    names = z.namelist()
assert sorted(names) == sorted(files), (names, sorted(files))
assert not any("对比文档" in n for n in names)
print(f"打包完成：{out}（{os.path.getsize(out)} 字节，{len(names)} 个文件）")
for n in names:
    print(" ", n)
PYEOF
sha256sum "$OUT" 2>/dev/null || shasum -a 256 "$OUT"

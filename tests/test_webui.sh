#!/bin/sh
# WebUI 交互模拟测试：假 ksu 桥 + 无头 Chromium，覆盖三页导航、
# 启动/停止/同步按钮、开关切换、慢状态请求与同步进行中导航不阻塞。
# 无无头浏览器时跳过（打印 SKIP），有则必须全过。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHROME=""
for c in "$HOME"/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell \
         chromium chromium-browser google-chrome; do
  if [ -x "$c" ]; then CHROME="$c"; break; fi
  command -v "$c" >/dev/null 2>&1 && { CHROME=$(command -v "$c"); break; }
done
if [ -z "$CHROME" ]; then echo "SKIP webui test: no headless chromium"; exit 0; fi
T=$(mktemp -d)
python3 - "$ROOT/module/webroot/index.html" "$T/webui_test.html" <<'PYEOF'
import sys
s = open(sys.argv[1]).read()
fake = '''<script>
window.__calls = []; window.__profile='light'; window.__scope='global'; window.__updated=0; window.__custom='# c\\n'; window.confirm=()=>true;
window.__execArgCounts=[]; window.__fakeExecLogic = async cmd => {
  window.__calls.push(cmd);
  const slow = window.__slowStatus && cmd.includes(' status');
  const delay = slow ? 4000 : (window.__slowSelfcheck && cmd.includes(' selfcheck') ? 3000 : (window.__slowAct && cmd.includes(' set-') ? 2500 : 60));
  await new Promise(r => setTimeout(r, delay));
  if (window.__failDot && cmd.includes(' set-dot')) return {errno:1, stdout: JSON.stringify({ok:false, error:"模拟失败"})};
  if (cmd.includes(' status')) return {errno:0, stdout: JSON.stringify({
    running:!!window.__running, ready:!!window.__running, version:window.__version||"v3.1", autostart:1, black:13215, white:28, queries:0,
    prev_available:true, rolled_back:false, private_dns_mode:window.__pdnsMode||'unknown',
    private_dns_hostname:window.__pdnsHost||'', scope_empty:!!window.__scopeEmpty,
    blocked:0, scope:window.__scope, profile:window.__profile, light_black:13209, full_black:window.__updated?237297:13209,
    allow_count:0, block_count:0, update_network:window.__net||'wifi', block_quic:1, block_dot:0, block_doh:1, mp_ad:1, tencent_ad:1, wechat_ad:1, ui_style:window.__uiStyle||'glass',
    tcp_strict:0, log:0, response:window.__response||"zero", updated:window.__updated, queries:120, blocked:45, top:"ads.example.com:30,tracker.example.net:15"})};
  if (cmd.includes(' diag')) return {errno:0, stdout: JSON.stringify({ok:true, version:"v2.0",
    running:true, pid:123, ready:true, autostart:1, autostart_off_marker:false,
    boot_completed:"1", profile:"light", scope:"global", meta_state:"ready",
    meta_lines:3, meta_icons:1, desired:"on", watchdog_pid:456,
    engine_started:1797919800, engine_restarts:2, meta_autogen:false,
    last_exit:btoa("reason=signal-stop signal=15 SIGTERM"),
    service_log:btoa(unescape(encodeURIComponent("[13:00:00] service.sh ok autostart"))),
    engine_log:btoa(""), meta_log:btoa("")})};
  if (cmd.includes(' selfcheck')) return {errno:0, stdout: JSON.stringify({ok:true,
    running:true, pid:123, ready:true, ipv4_active:true, ipv6_active:true,
    desired:"on", watchdog_pid:456, queries:130, blocked:50,
    queries_delta:10, blocked_delta:5, profile:"light", mp_ad:1, tencent_ad:1, wechat_ad:1,
    checks:"gdt.qq.com=block;mp.weixin.qq.com=allow;"})};
  if (cmd.includes(' get-log')) return {errno:0, stdout: JSON.stringify({ok:true, truncated:!!window.__logTruncated,
    log:btoa('1797939659 BLOCK doh.pub uid=10324\\n1797939731 BLOCK dot.pub uid=10324\\n')})};
  if (cmd.includes(' upload-issue')) return {errno:0, stdout: JSON.stringify({ok:true, uploaded:true, receipt:'ML-20261222-0007'})};
  if (cmd.includes(' get-app-lists')) return {errno:0, stdout: JSON.stringify(
    {allow:["com.example.chat"], block:[]})};
  if (cmd.includes(' get-icon')) return {errno:0, stdout: JSON.stringify(
    {ok:true, icon:"data:image/png;base64,iVBORw0KGgo="})};
  if (cmd.includes(' get-apps')) return {errno:0, stdout: JSON.stringify({meta_state:"ready", apps:[
    {pkg:"com.android.settings", label:"设置", icon:"meta", allow:false, block:false, system:true},
    {pkg:"com.android.dialer", label:"电话", icon:"meta", allow:false, block:false, system:true},
    {pkg:"com.example.chat", label:"聊天应用", icon:"", allow:true, block:false, system:false}]})};
  if (cmd.includes(' get-custom')) return {errno:0, stdout: JSON.stringify({custom:btoa(window.__custom)})};
  if (cmd.trim().endsWith(' start')) window.__running = true;
  if (cmd.trim().endsWith(' stop')) window.__running = false;
  if (cmd.includes(' set-custom')) { window.__custom = atob(cmd.trim().split(' ').pop()); return {errno:0, stdout: JSON.stringify({ok:true})}; }
  if (cmd.includes(' set-profile full')) window.__profile='full';
  if (cmd.includes(' set-profile light')) window.__profile='light';
  if (cmd.includes(' set-scope apps')) window.__scope='apps';
  if (cmd.includes(' set-scope global')) window.__scope='global';
  const rm = cmd.match(/set-response (zero|nxdomain|refused|drop|localhost|servfail|nodata)/); if (rm) window.__response=rm[1];
  const nm = cmd.match(/set-update-network (wifi|mobile|both)/);
  if (nm) window.__net = nm[1];
  if (cmd.includes(' get-sources')) return {errno:0, stdout: JSON.stringify(
    {sources:btoa("x|https://example.com/manifest.json|manifest\\n")})};
  if (cmd.includes(' sync')) { await new Promise(r=>setTimeout(r,800));
    window.__updated = 2000000000;
    return {errno:0, stdout: JSON.stringify({ok:true, changed:true})}; }
  return {errno:0, stdout: JSON.stringify({ok:true})};
};
window.ksu = {exec: function(cmd, options, callbackName) {
  window.__execArgCounts.push(arguments.length);
  if (typeof callbackName !== 'string') { const end=Date.now()+1000; while(Date.now()<end){} return ''; }
  window.__fakeExecLogic(cmd).then(r => window[callbackName] && window[callbackName](r.errno, r.stdout, r.stderr));
}};
/* 官方桥签名：listPackages 返回 JSON 字符串，
   getPackagesInfo 收 JSON 字符串、返回 JSON 字符串（v1.3 根因回归） */
window.ksu.listPackages = t => JSON.stringify(
  ["com.example.chat", "com.android.settings", "com.android.dialer", "com.example.noicon"]);
window.ksu.getPackagesInfo = json => {
  const names = JSON.parse(json);
  return JSON.stringify(names.map(n => ({
    packageName:n, isSystem:n.startsWith("com.android."), uid:10001,
    appLabel:{"com.example.chat":"聊天应用","com.android.settings":"设置",
              "com.android.dialer":"电话"}[n] || ""})));
};
window.addEventListener('error', e => { document.title = 'JSERR:' + e.message; });
</script>'''
s = s.replace('<script>\n"use strict";', fake + '<script>\n"use strict";', 1)
test = '''<script>
setTimeout(async () => {
  const out = [], sleep = ms => new Promise(r => setTimeout(r, ms));
  const waitFor = async fn => { for (let i = 0; i < 60; i++) {
      if (fn()) return true; await sleep(200); } return fn(); };
  const active = id => document.querySelector(id).classList.contains('active');
  await sleep(400);
  // 三页切换
  document.querySelector('[data-page="apps"]').click(); await sleep(50);
  out.push('appsInstant=' + active('#page-apps'));
  await waitFor(() => document.querySelector('#appList').innerHTML.includes('ksu://icon/'));
  await sleep(300);
  out.push('apps=' + active('#page-apps'));
  const listHtml = document.querySelector('#appList').innerHTML;
  out.push('labelShown=' + (listHtml.includes('聊天应用') && listHtml.includes('设置') && listHtml.includes('电话')));
  out.push('pkgShown=' + listHtml.includes('com.example.chat'));
  renderApps();
  out.push('iconSrc=' + document.querySelector('#appList').innerHTML.includes('ksu://icon/com.android.settings'));
  out.push('iconFallback=' + listHtml.includes('icon-fallback'));
  const search = document.querySelector('#appSearch');
  search.value = '聊天'; search.dispatchEvent(new Event('input')); await sleep(300);
  out.push('searchByLabel=' + document.querySelector('#appList').innerHTML.includes('com.example.chat'));
  search.value = 'settings'; search.dispatchEvent(new Event('input')); await sleep(300);
  out.push('searchByPkg=' + document.querySelector('#appList').innerHTML.includes('设置'));
  search.value = ''; search.dispatchEvent(new Event('input')); await sleep(300);
  document.querySelector('[data-page="settings"]').click(); await sleep(300);
  out.push('settings=' + active('#page-settings'));
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  out.push('home=' + active('#page-home'));
  // 启动/停止按钮
  const btns = Array.from(document.querySelectorAll('.actions button')).map(b => b.id);
  out.push('btnOrder=' + btns.join(','));
  document.querySelector('#btnToggle').click(); await sleep(700);
  out.push('startToast=' + document.querySelector('#toast').textContent);
  out.push('toggleShowsStop=' + (document.querySelector('#btnToggle').textContent === '停止'));
  document.querySelector('#btnToggle').click(); await sleep(700);
  out.push('stopToast=' + document.querySelector('#toast').textContent);
  out.push('toggleShowsStart=' + (document.querySelector('#btnToggle').textContent === '启动'));
  // 同步进行中导航可点（不被忙碌禁用）
  out.push('syncBtnDefaultNoHighlight=' +
    !document.querySelector('#btnSync').classList.contains('syncing'));
  document.querySelector('#btnSync').click(); await sleep(300);
  out.push('syncBtnHighlightDuringSync=' +
    document.querySelector('#btnSync').classList.contains('syncing'));
  out.push('navEnabledDuringSync=' +
    !document.querySelector('[data-page="apps"]').disabled);
  document.querySelector('[data-page="apps"]').click(); await sleep(200);
  out.push('appsDuringSync=' + active('#page-apps'));
  await sleep(2200);
  out.push('syncBtnRestoredAfterSync=' +
    !document.querySelector('#btnSync').classList.contains('syncing'));
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  // 开关切换
  const sw = document.querySelector('#swQuic');
  sw.checked = false; sw.dispatchEvent(new Event('change')); await sleep(500);
  out.push('quicCall=' + window.__calls.some(c => c.includes('set-quic 0')));
  // 全量未同步点全量：自动同步后切换
  document.querySelector('#profileFull').click(); await waitFor(() => window.__profile === 'full');
  out.push('profileFull=' + (window.__profile === 'full'));
  document.querySelector('#profileLight').click(); await sleep(600);
  out.push('profileLight=' + (window.__profile === 'light'));
  // 按应用拦截确认后切换且不重复弹
  document.querySelector('#scopeApps').click(); await waitFor(() => window.__scope === 'apps');
  out.push('scopeApps=' + (window.__scope === 'apps'));
  document.querySelector('#scopeGlobal').click(); await sleep(600);
  out.push('scopeGlobal=' + (window.__scope === 'global'));
  // 自定义规则页：入口、加黑、加白、删除、保存回显
  document.querySelector('#btnCustomEntry').click(); await sleep(400);
  out.push('customPage=' + active('#page-custom'));
  document.querySelector('#quickDomain').value = 'ads.test.com';
  document.querySelector('#btnQuickBlack').click(); await waitFor(() => window.__custom.includes('ads.test.com'));
  out.push('quickBlack=' + window.__custom.includes('ads.test.com'));
  document.querySelector('#quickDomain').value = 'good.test.com';
  document.querySelector('#btnQuickWhite').click(); await waitFor(() => window.__custom.includes('@@good.test.com'));
  out.push('quickWhite=' + window.__custom.includes('@@good.test.com$important'));
  out.push('customCountShown=' + document.querySelector('#customCount').textContent.includes('条'));
  document.querySelector('[data-custom-filter="white"]').click(); await sleep(100);
  out.push('customFilterWhite=' + (document.querySelector('#customList').textContent.includes('good.test.com') && !document.querySelector('#customList').textContent.includes('ads.test.com') && document.querySelector('[data-custom-filter="white"]').textContent.includes('1')));
  document.querySelector('[data-custom-filter="black"]').click(); await sleep(100);
  out.push('customFilterBlack=' + (document.querySelector('#customList').textContent.includes('ads.test.com') && !!document.querySelector('.badge-black')));
  const cs=document.querySelector('#customSearch'); cs.value='good'; cs.dispatchEvent(new Event('input')); await sleep(300);
  out.push('customSearchNone=' + document.querySelector('#customList').textContent.includes('没有符合'));
  document.querySelector('[data-custom-filter="all"]').click(); await sleep(300);
  out.push('customSearchHit=' + (document.querySelector('#customList').textContent.includes('good.test.com') && !!document.querySelector('.badge-white')));
  cs.value=''; cs.dispatchEvent(new Event('input')); await sleep(300);
  const del = document.querySelector('[data-del="0"]');
  if (del) del.click(); await sleep(700);
  out.push('customDeleted=' + !window.__custom.includes('ads.test.com'));
  // v2.9 一键清空：二次确认取消不删、确认后全清立即生效、按钮恢复
  out.push('customClearBtns=' + (!!document.querySelector('#btnClearCustom') &&
    !!document.querySelector('#btnClearCustomSettings')));
  document.querySelector('#quickDomain').value = 'ads2.test.com';
  document.querySelector('#btnQuickBlack').click();
  await waitFor(() => window.__custom.includes('ads2.test.com'));
  window.confirm = () => false;
  document.querySelector('#btnClearCustom').click(); await sleep(300);
  out.push('customClearCancel=' + window.__custom.includes('ads2.test.com'));
  window.confirm = () => true;
  document.querySelector('#btnClearCustom').click();
  await waitFor(() => !window.__custom.includes('ads2.test.com') &&
    !window.__custom.includes('good.test.com'));
  await sleep(300);
  out.push('customCleared=' + (!window.__custom.includes('test.com') &&
    document.querySelector('#customCount').textContent.includes('共 0 条')));
  const clearBtn = document.querySelector('#btnClearCustom');
  out.push('customClearRestored=' + (!clearBtn.classList.contains('pressing') &&
    !clearBtn.disabled));
  out.push('customClearToast=' + document.querySelector('#toast').textContent.includes('已清空'));
  document.querySelector('[data-page="home"]').click(); await sleep(300);
  // 控制台真实记录 + Top 域名渲染
  const consoleText = document.querySelector('#console').textContent;
  out.push('consoleLogs=' + (consoleText.includes('已启动') && consoleText.includes('已停止')));
  out.push('consoleTime=' + /\[\d{2}:\d{2}:\d{2}\]/.test(consoleText));
  const topHtml = document.querySelector('#topList').innerHTML;
  out.push('topShown=' + (topHtml.includes('ads.example.com') && topHtml.includes('30')));
  out.push('topOrder=' + (topHtml.indexOf('ads.example.com') < topHtml.indexOf('tracker.example.net')));
  // 自动更新网络三选一：展开、选仅流量、再选WiFi+流量，标签与调用回显
  document.querySelector('[data-page="settings"]').click(); await sleep(300);
  out.push('netDefaultLabel=' + (document.querySelector('#netModeLabel').textContent === '仅 WiFi 更新'));
  document.querySelector('#btnNetMode').click(); await sleep(200);
  out.push('netOptionsOpen=' + document.querySelector('#netOptions').classList.contains('open'));
  document.querySelector('[data-net="mobile"]').click();
  await waitFor(() => window.__net === 'mobile');
  out.push('netMobileCall=' + window.__calls.some(c => c.includes('set-update-network mobile')));
  await sleep(600);
  out.push('netMobileLabel=' + (document.querySelector('#netModeLabel').textContent === '仅流量更新'));
  out.push('netMobileActive=' + document.querySelector('[data-net="mobile"]').classList.contains('active'));
  document.querySelector('#btnNetMode').click(); await sleep(200);
  document.querySelector('[data-net="both"]').click();
  await waitFor(() => window.__net === 'both');
  await sleep(600);
  out.push('netBothLabel=' + (document.querySelector('#netModeLabel').textContent === 'WiFi+流量更新'));
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  // 点击即生效：ctl 慢 2.5s 时界面先变；失败回滚
  window.__slowAct = true;
  const swq = document.querySelector('#swQuic');
  const beforeQ = swq.checked;
  swq.checked = !beforeQ; swq.dispatchEvent(new Event('change')); await sleep(150);
  out.push('optimisticSwitch=' + (swq.checked === !beforeQ));
  document.querySelector('#btnToggle').click(); await sleep(150);
  out.push('optimisticToggle=' + (document.querySelector('#btnToggle').textContent === '停止'));
  window.__slowAct = false;
  await sleep(3500);
  window.__failDot = true;
  const swd = document.querySelector('#swDot');
  swd.checked = true; swd.dispatchEvent(new Event('change')); await sleep(800);
  out.push('rollbackSwitch=' + (swd.checked === false));
  window.__failDot = false;
  // 自启开关存在且默认开
  out.push('autostartSwitch=' + (document.querySelector('#swAutostart') && document.querySelector('#swAutostart').checked === true));
  // 诊断区：API 路径/包数/设置名称/service.log
  document.querySelector('[data-page="settings"]').click(); await sleep(300);
  document.querySelector('#btnDiag').click(); await sleep(1200);
  const diagText = document.querySelector('#diagView').textContent;
  out.push('diagApi=' + (diagText.startsWith('最新错误:') && diagText.split(String.fromCharCode(10))[2].startsWith('最近开屏扫描:') && !diagText.includes('应用 API 路径')));
  out.push('diagServiceLog=' + diagText.includes('autostart'));
  out.push('diagAutostart=' + diagText.includes('开机自启: 开'));
  out.push('diagWatchdog=' + (diagText.includes('历史拉起次数: 2') && diagText.includes('旧退出记录已省略')));
  window.__copied = '';
  Object.defineProperty(navigator, 'clipboard', {value:{writeText: async t => { window.__copied = t; }}, configurable:true});
  document.querySelector('#btnDiagCopy').click(); await sleep(400);
  out.push('diagCopy=' + (window.__copied.startsWith('最新错误:') && window.__copied.includes('service.log')));
  out.push('diagCopyToast=' + document.querySelector('#toast').textContent.includes('已复制'));
  out.push('diagLatestFirst=' + (diagText.includes('最新问题') && diagText.indexOf('最新问题') < diagText.indexOf('当前状态') && !diagText.includes('诊断字段清单')));
  // v3.0 复制日志按钮：一键复制全部日志、完成恢复
  window.__copied = '';
  document.querySelector('#btnCopyLog').click(); await sleep(400);
  out.push('logCopy=' + (window.__copied.includes('BLOCK doh.pub') && window.__copied.includes('BLOCK dot.pub')));
  out.push('logCopyToast=' + document.querySelector('#toast').textContent.includes('已复制全部流量日志'));
  out.push('logCopyRestored=' + !document.querySelector('#btnCopyLog').classList.contains('pressing'));
  document.querySelector('#sourceUrl').value='https://example.com/list.txt';
  document.querySelector('#btnAddSource').click(); await sleep(500);
  out.push('addSourceCall=' + window.__calls.some(c => c.includes('add-source')));
  out.push('addSourceCleared=' + (document.querySelector('#sourceUrl').value===''));
  // 界面风格五套切换 + 持久化
  out.push('styleDefaultGlass=' + (document.documentElement.dataset.style === 'glass'));
  out.push('styleLabelDefault=' + (document.querySelector('#styleLabel').textContent === '透明反光玻璃'));
  document.querySelector('#btnStylePick').click(); await sleep(150);
  out.push('styleMenuOpen=' + document.querySelector('#styleMenu').classList.contains('open'));
  document.querySelector('[data-style-opt="material"]').click(); await sleep(150);
  out.push('styleMenuClosed=' + !document.querySelector('#styleMenu').classList.contains('open'));
  out.push('styleLabelMaterial=' + (document.querySelector('#styleLabel').textContent === '熔融银液'));
  for (const st of ['jade','material','titan','miuix','aurora','glass','terminal','newspaper','hud','amp','bento']){
    document.querySelector('[data-style-opt="' + st + '"]').click(); await sleep(450);
    out.push('style_' + st + '=' + (document.documentElement.dataset.style === st &&
      localStorage.getItem('ml-style') === st &&
      document.querySelector('[data-style-opt="' + st + '"]').classList.contains('active')));
  }
  out.push('styleCtlCall=' + window.__calls.some(c => c.includes('set-ui-style glass')));
  out.push('mpSwitchOn=' + (document.querySelector('#swMpAd') && document.querySelector('#swMpAd').checked === true));
  out.push('dohSwitchOn=' + (document.querySelector('#swDoh') && document.querySelector('#swDoh').checked === true));
  // v2.5 无常驻高亮：无 primary 类、同组按钮默认底色一致
  out.push('noPrimaryClass=' + (document.querySelectorAll('.primary').length === 0));
  const allBtns = Array.from(document.querySelectorAll('button'));
  out.push('allButtonsPressedRule=' + (allBtns.length >= 30 &&
    Array.from(document.styleSheets).some(sh => { try {
      return Array.from(sh.cssRules).some(r => r.selectorText === 'button:active:not(:disabled)');
    } catch(e){ return false; } })));
  const noTrans = document.createElement('style');
  noTrans.textContent = '*{transition:none !important}';
  document.head.appendChild(noTrans);
  await sleep(100);
  const bgOf = id => getComputedStyle(document.querySelector(id)).backgroundColor;
  out.push('btnGroupSameColor=' + (bgOf('#btnSaveSources') === bgOf('#btnReload') &&
    bgOf('#btnDiag') === bgOf('#btnDiagCopy') && bgOf('#btnDiag') === bgOf('#btnSelfcheck')));
  // v2.7 点击只弹窗：不收集/不复制诊断，弹窗延迟量化；发送才收集
  const callsBefore = window.__calls.filter(c => c.includes(' selfcheck')).length;
  const t0 = performance.now();
  document.querySelector('#btnSelfcheck').click();
  const dialogMs = performance.now() - t0;
  out.push('issueDialogMs=' + dialogMs.toFixed(1));
  out.push('issueDialogInstant=' + (document.querySelector('#issueDialog').style.display === 'flex' &&
    dialogMs < 50 && window.__issueDialogMs < 50));
  await sleep(300);
  out.push('issueNoCollectOnClick=' + (window.__calls.filter(c => c.includes(' selfcheck')).length === callsBefore));
  out.push('issueDialogOpen=' + (document.querySelector('#issueDialog').style.display === 'flex'));
  document.querySelector('#issueDesc').value = '酷安开屏广告还在';
  document.querySelector('#btnIssueSend').click(); await sleep(900);
  out.push('issueCollectOnSend=' + (window.__calls.filter(c => c.includes(' selfcheck')).length === callsBefore &&
    window.__calls.some(c => c.includes(' upload-issue'))));
  const scText = document.querySelector('#diagView').textContent;
  out.push('selfcheckShown=' + (scText.includes('一键上传问题') && scText.includes('上传成功')));
  out.push('issueReceiptShown=' + scText.includes('回执编号：ML-20261222-0007'));
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  // 慢状态请求期间导航立即切换
  window.__slowStatus = true;
  document.querySelector('#btnRetry').click(); await sleep(200);
  document.querySelector('[data-page="settings"]').click(); await sleep(200);
  out.push('settingsDuringSlowStatus=' + active('#page-settings'));

  // v2.0 导航紧凑胶囊（玻璃版不再全宽长条）+ 设置图标 + 颜色设置
  document.querySelector('[data-style-opt="glass"]').click(); await sleep(200);
  const navEl = document.querySelector('nav');
  const navCs = getComputedStyle(navEl);
  out.push('navFixed=' + (navCs.position === 'fixed'));
  out.push('navCompact=' + (navEl.getBoundingClientRect().width < innerWidth - 8));
  out.push('navCentered=' + (Math.abs(navEl.getBoundingClientRect().left +
    navEl.getBoundingClientRect().width / 2 - document.documentElement.clientWidth / 2) < 3));
  document.querySelector('[data-page="settings"]').click(); await sleep(300);
  out.push('settingIcons=' + (document.querySelectorAll('.chip svg').length >= 8));
  // v3.47 色板懒建：点开哪类才建哪类，逐个点开后每类应有 65+ 色
  for (const k of ['on','off','accent','ambient','btn']){
    document.querySelector('[data-color-pick="' + k + '"]').click(); await sleep(80);
  }
  out.push('colorRows=' + (['on','off','accent','ambient','btn'].every(k =>
    document.querySelector('[data-color-pick="' + k + '"]') &&
    document.querySelectorAll('#palette-' + k + ' .swatch').length >= 65)));
  document.querySelector('[data-color-pick="on"]').click(); await sleep(150);
  out.push('paletteOpen=' + document.querySelector('#palette-on').classList.contains('open'));
  document.querySelector('#palette-on .swatch[data-color-val="#0f9d63"]').click(); await sleep(200);
  out.push('colorOnApplied=' + (getComputedStyle(document.documentElement)
    .getPropertyValue('--user-on').trim() === '#0f9d63'));
  out.push('colorOnLabel=' + (document.querySelector('#label-on').textContent === '翡翠绿'));
  document.querySelector('[data-color-pick="accent"]').click(); await sleep(150);
  document.querySelector('#palette-accent .swatch[data-color-val="#1e88e5"]').click(); await sleep(200);
  const savedColors = JSON.parse(localStorage.getItem('ml-colors') || '{}');
  out.push('colorPersist=' + (savedColors.on === '#0f9d63' && savedColors.accent === '#1e88e5'));
  out.push('colorCtlCall=' + window.__calls.some(c => c.includes('set-ui-colors') && c.includes('on=#0f9d63')));
  out.push('colorContrastGuard=' + (typeof window.__mlContrast === 'function' &&
    window.__mlContrast('#ffffff', '#000000') > 20));
  // v2.8 背景氛围色全风格：固定氛围层 + 选色瞬间生效（Miuix 亦然）
  document.querySelector('[data-color-pick="ambient"]').click(); await sleep(150);
  document.querySelector('#palette-ambient .swatch[data-color-val="#fcd34d"]').click(); await sleep(200);
  const glowVar = getComputedStyle(document.documentElement).getPropertyValue('--ambient-glow');
  const beforeCs = getComputedStyle(document.body, '::before');
  out.push('ambientGlowVar=' + (glowVar.includes('252') && glowVar.includes('211')));
  out.push('ambientLayerFixed=' + (beforeCs.position === 'fixed' &&
    beforeCs.backgroundImage.includes('radial-gradient')));
  // v2.8 按键颜色：默认态生效 + 文字对比守卫
  document.querySelector('[data-color-pick="btn"]').click(); await sleep(150);
  document.querySelector('#palette-btn .swatch[data-color-val="#2563eb"]').click(); await sleep(200);
  out.push('btnColorApplied=' + (getComputedStyle(document.documentElement)
    .getPropertyValue('--user-btn').trim() === '#2563eb'));
  out.push('btnColorText=' + (getComputedStyle(document.documentElement)
    .getPropertyValue('--user-btn-text').trim() === '#ffffff'));
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  const actBtn = document.querySelector('.actions button');
  out.push('btnColorOnButton=' + (getComputedStyle(actBtn).backgroundColor === 'rgb(37, 99, 235)'));

  // ---- v3.1 脚本/WebUI 线回归 ----
  window.__slowStatus = false;
  out.push('ctlTimeouts=' + (window.__ctlTimeoutMs('sync') === 320000 &&
    window.__ctlTimeoutMs('start') === 60000 &&
    window.__ctlTimeoutMs('status') === 30000 &&
    window.__ctlTimeoutMs('rollback-rules') === 60000));
  out.push('refreshInterval=' + (window.__refreshIntervalMs === 360000));
  // P1-4 脏标记顶层：没点主题切换，编辑后 loadSettings 不覆盖
  document.querySelector('[data-page="settings"]').click(); await sleep(300);
  const ct = document.querySelector('#customText');
  ct.value = 'my-edit.example.com';
  ct.dispatchEvent(new Event('input'));
  const st = document.querySelector('#sourcesText');
  st.value = 'mine|https://example.com/list.txt|raw';
  st.dispatchEvent(new Event('input'));
  await loadSettings(); await sleep(200);
  out.push('dirtyPreserved=' + (ct.value === 'my-edit.example.com' &&
    st.value.includes('mine|https://')));
  editorDirty.custom = false; editorDirty.sources = false;
  // 回退上一版按钮
  await refresh(true); await sleep(200);
  const rbBtn = document.querySelector('#btnRollbackRules');
  out.push('rollbackBtnEnabled=' + (!!rbBtn && !rbBtn.disabled));
  rbBtn.click(); await sleep(600);
  out.push('rollbackCall=' + window.__calls.some(c => c.includes('rollback-rules')));
  out.push('rollbackToast=' + document.querySelector('#toast').textContent.includes('恢复上一版'));
  // 上传弹窗明示明文/IP/保留期 + 只复制不上传
  const uploadBefore = window.__calls.filter(c => c.includes(' upload-issue')).length;
  document.querySelector('#btnSelfcheck').click(); await sleep(200);
  const dlgText = document.querySelector('#issueDialog').textContent;
  out.push('issuePrivacyShown=' + (dlgText.includes('未加密') &&
    dlgText.includes('IP') && dlgText.includes('90 天')));
  window.__copied = '';
  document.querySelector('#btnIssueCopyOnly').click(); await sleep(600);
  out.push('issueCopyOnly=' + (document.querySelector('#issueDialog').style.display === 'none' &&
    window.__calls.filter(c => c.includes(' upload-issue')).length === uploadBefore &&
    window.__copied.length > 0));
  // 复制失败如实提示（clipboard 拒绝 + execCommand 返回 false）
  Object.defineProperty(navigator, 'clipboard',
    {value:{writeText: async () => { throw new Error('denied'); }}, configurable:true});
  Object.defineProperty(document, 'execCommand', {value: () => false, configurable:true});
  document.querySelector('#btnDiagCopy').click(); await sleep(500);
  out.push('diagCopyFailHonest=' +
    document.querySelector('#toast').textContent.includes('复制失败'));
  Object.defineProperty(navigator, 'clipboard',
    {value:{writeText: async t => { window.__copied = t; }}, configurable:true});
  // 日志复制截断诚实文案
  window.__logTruncated = true; window.__copied = '';
  document.querySelector('#btnCopyLog').click(); await sleep(500);
  out.push('logCopyTruncatedHonest=' +
    document.querySelector('#toast').textContent.includes('最后 64KB'));
  window.__logTruncated = false;
  // 保存按钮进行中态
  window.__slowAct = true;
  const saveBtn = document.querySelector('#btnSaveCustom');
  saveBtn.click(); await sleep(200);
  out.push('saveBtnPressing=' + (saveBtn.classList.contains('pressing') && saveBtn.disabled));
  window.__slowAct = false;
  await sleep(3200);
  out.push('saveBtnRestored=' + (!saveBtn.classList.contains('pressing')));
  // 应用列表缓存：再次进页不重跑
  document.querySelector('[data-page="apps"]').click(); await sleep(300);
  const appsCount1 = window.__appsRefreshCount;
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  document.querySelector('[data-page="apps"]').click(); await sleep(300);
  out.push('appsCacheNoRerun=' + (window.__appsRefreshCount === appsCount1));
  // 图标缓存上限
  for (let i = 0; i < 250; i++) iconCacheSet('com.cap' + i, 'data:,x');
  out.push('iconCacheCapped=' + (iconCache.size <= 200));
  // ui_style 从 ctl 读回恢复（清 localStorage）
  localStorage.removeItem('ml-style');
  window.__uiStyle = 'aurora';
  await refresh(true); await sleep(200);
  out.push('uiStyleRestored=' + (document.documentElement.dataset.style === 'aurora' &&
    localStorage.getItem('ml-style') === 'aurora'));
  window.__uiStyle = 'glass';
  await refresh(true); await sleep(200);
  // 私人 DNS 检测提醒 + 空名单提示 + 版本从 ctl 读
  window.__pdnsMode = 'hostname'; window.__pdnsHost = 'dot.pub';
  window.__version = 'v9.9-test';
  await refresh(true); await sleep(200);
  out.push('privateDnsWarn=' +
    document.querySelector('#dohDesc').textContent.includes('dot.pub'));
  out.push('versionFromCtl=' +
    document.querySelector('#brandSub').textContent.includes('v9.9-test'));
  window.__pdnsMode = 'unknown'; window.__pdnsHost = ''; window.__version = 'v3.1';
  window.__scope = 'apps'; window.__scopeEmpty = true;
  await refresh(true); await sleep(200);
  out.push('scopeEmptyWarn=' +
    document.querySelector('#scopeDesc').textContent.includes('名单为空'));
  window.__scope = 'global'; window.__scopeEmpty = false;
  await refresh(true); await sleep(200);
  // P1-9 按下对比度逐风格/深浅 + 无 !important
  delete uiColors.accent; applyColors(false);
  let pressOk = true;
  for (const sty of ['jade','material','titan','miuix','aurora','glass','terminal','newspaper','hud','amp','bento']){
    applyStyle(sty, false);
    for (const th of ['light','dark']){
      document.documentElement.dataset.theme = th;
      const cs = getComputedStyle(document.documentElement);
      const p1 = cs.getPropertyValue('--press1').trim();
      const p2 = cs.getPropertyValue('--press2').trim();
      if (!(window.__mlContrast(p1, '#ffffff') >= 4.5 &&
            window.__mlContrast(p2, '#ffffff') >= 4.5)) pressOk = false;
    }
  }
  out.push('pressContrastAllStyles=' + pressOk);
  let pressImportant = false;
  for (const sh of document.styleSheets){
    try { for (const r of sh.cssRules){
      if (r.selectorText === 'button:active:not(:disabled)' &&
          r.cssText.includes('important')) pressImportant = true;
    } } catch(e){}
  }
  out.push('pressNoImportant=' + !pressImportant);
  applyStyle('glass', false);
  delete document.documentElement.dataset.theme;
  // v3.2 按键颜色只管 nav/普通按钮，不再覆盖 choice 卡片（氛围渐变体系）
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  const choiceEl = document.querySelector('#scopeApps');
  const choiceCs = getComputedStyle(choiceEl);
  const navBg = getComputedStyle(document.querySelector('[data-page="apps"]')).backgroundColor;
  out.push('btnColorNavOnly=' + (navBg === 'rgb(37, 99, 235)' &&
    choiceCs.backgroundColor !== 'rgb(37, 99, 235)' &&
    choiceCs.backgroundImage === 'none'));
  applyStyle('aurora', false); await sleep(100);
  const activeChoice = document.querySelector('.choice.active');
  out.push('choiceAmbientBadge=' + (activeChoice &&
    getComputedStyle(activeChoice, ':after').content.includes('已启用') &&
    getComputedStyle(activeChoice).backgroundImage.includes('gradient')));
  applyStyle('glass', false); await sleep(100);
  const glassChoice = document.querySelector('.choice.active');
  out.push('choiceOldStyleRestored=' + (glassChoice &&
    getComputedStyle(glassChoice, ':after').content.includes('已启用')));
  // v3.3 点击延迟修复：pending 中拨回不吞点击、按钮不禁用、
  // 全量未同步先乐观变色、风格连点 ctl 合并
  document.querySelector('[data-page="home"]').click(); await sleep(200);
  window.__slowAct = true;
  const swq2 = document.querySelector('#swQuic');
  const qBefore = swq2.checked;
  const quicCallsBefore = window.__calls.filter(c => c.includes('set-quic')).length;
  swq2.checked = !qBefore; swq2.dispatchEvent(new Event('change'));
  swq2.checked = qBefore; swq2.dispatchEvent(new Event('change'));
  out.push('switchFlipBackSync=' + (swq2.checked === qBefore));
  window.__slowAct = false;
  await sleep(6000);
  out.push('switchFlipBackFinal=' + (swq2.checked === qBefore));
  out.push('switchFlipBackCtl=' +
    (window.__calls.filter(c => c.includes('set-quic')).length - quicCallsBefore === 1));
  const tg = document.querySelector('#btnToggle');
  const tgBefore = tg.textContent;
  tg.click(); const tgMid = tg.textContent; tg.click();
  out.push('toggleBackSync=' + (tg.textContent === tgBefore && tgMid !== tgBefore));
  out.push('toggleNotDisabledPending=' + !tg.disabled);
  await sleep(1500);
  out.push('toggleBackFinal=' + (tg.textContent === tgBefore));
  window.__slowAct = true;
  document.querySelector('#scopeApps').click();
  out.push('scopeOptimisticSync=' + document.querySelector('#scopeApps').classList.contains('active'));
  out.push('scopeNotDisabledPending=' + !document.querySelector('#scopeApps').disabled);
  document.querySelector('#scopeGlobal').click();
  out.push('scopeBackSync=' + document.querySelector('#scopeGlobal').classList.contains('active'));
  window.__slowAct = false;
  await sleep(6000);
  out.push('scopeBackFinal=' + (window.__scope === 'global'));
  window.__updated = 0; state.updated = 0;
  state.full_black = state.light_black; state.profile = 'light';
  renderStatus('');
  document.querySelector('#profileFull').click();
  out.push('profileFullOptimisticSync=' +
    document.querySelector('#profileFull').classList.contains('active'));
  await waitFor(() => window.__profile === 'full');
  out.push('profileFullAfterSync=' + (window.__profile === 'full'));
  document.querySelector('#profileLight').click();
  await waitFor(() => window.__profile === 'light');
  const styleCallsBefore = window.__calls.filter(c => c.includes('set-ui-style')).length;
  for (const st of ['jade','material','titan','miuix','aurora','glass'])
    document.querySelector('[data-style-opt="' + st + '"]').click();
  out.push('styleRapidVisualSync=' + (document.documentElement.dataset.style === 'glass'));
  await sleep(800);
  out.push('styleRapidCtlCoalesced=' +
    (window.__calls.filter(c => c.includes('set-ui-style')).length - styleCallsBefore <= 2));
  // v3.4 真机修复：报纸深色菜单可读、HUD 卡片不裁菜单、终端无括号
  applyStyle('newspaper', false);
  document.documentElement.dataset.theme = 'dark';
  const menuBg = getComputedStyle(document.querySelector('#styleMenu')).backgroundColor;
  out.push('newspaperMenuReadable=' + (menuBg !== 'rgb(45, 27, 71)'));
  applyStyle('hud', false);
  const cardClip = getComputedStyle(document.querySelector('#page-settings .card')).clipPath;
  out.push('hudCardNotClipped=' + (cardClip === 'none'));
  applyStyle('terminal', false);
  const termBefore = getComputedStyle(document.querySelector('.choice b'), ':before').content;
  out.push('terminalNoBrackets=' + (!termBefore.includes('[')));
  out.push('floatMarkCard=' + !!document.querySelector('#floatMarkCard #btnMarkCapture'));
  out.push('floatSwitches=' + (!document.querySelector('#swFloat') && !document.querySelector('#swFloat2') && !!document.querySelector('#goWall') && !!document.querySelector('#wallDialog')));
  out.push('cleanBrowseCard=' + (!!document.querySelector('#cleanBrowseCard #btnCleanOpen') && !!document.querySelector('#cleanFrame')));
  out.push('cleanHideRevoke=' + !!document.querySelector('#cleanHideList'));
  applyStyle('glass', false);
  delete document.documentElement.dataset.theme;
  out.push('singleSyncBtn=' + (document.querySelectorAll('#btnSync').length === 1 &&
    !document.querySelector('#btnSync2') && ![...document.querySelectorAll('button')].some(b=>b.textContent.includes('立即同步'))));
  out.push('noForceSkipBtn=' + ![...document.querySelectorAll('button')].some(b=>b.textContent.includes('强制重新拉取')));
  await loadDiag(true); await refreshSkipRulesState(true);
  const perfCalls0 = window.__calls.length;
  document.querySelector('[data-page="settings"]').click(); await sleep(250);
  document.querySelector('[data-page="home"]').click(); await sleep(100);
  document.querySelector('[data-page="settings"]').click(); await sleep(250);
  const perfNew = window.__calls.slice(perfCalls0);
  out.push('settingsRepeatNoCtl=' + !perfNew.some(c =>
    c.includes(' get-custom') || c.includes(' get-sources') ||
    c.includes(' diag') || c.includes(' skip-rules-info')));
  const customCalls0 = window.__calls.filter(c => c.includes(' get-custom')).length;
  document.querySelector('#btnCustomEntry').click(); await sleep(200);
  document.querySelector('[data-page="home"]').click(); await sleep(100);
  document.querySelector('#btnCustomEntry').click(); await sleep(200);
  out.push('customRepeatNoCtl=' +
    (window.__calls.filter(c => c.includes(' get-custom')).length === customCalls0));
  // v3.51 顺序/胶囊/性能量化
  const pos = (a,b) => !!(document.querySelector(a).compareDocumentPosition(document.querySelector(b)) & Node.DOCUMENT_POSITION_FOLLOWING);
  out.push('adCleanUnderGlobal=' + (pos('#scopeGlobal','#swA11y') && pos('#scopeRowTitle','#swA11y') && pos('#swA11y','#swQuic') &&
    !!document.querySelector('#btnA11yApps') && !!document.querySelector('#btnA11yClicks') &&
    !!document.querySelector('#btnSkipRules') && !!document.querySelector('#btnSkipRulesImport') &&
    !!document.querySelector('#skipRulesUrl') && !!document.querySelector('#a11ySpeedSeg') &&
    !!document.querySelector('#scopeApps') && !!document.querySelector('#goWall')));
  const styleCalls351 = window.__calls.filter(c=>c.includes('set-ui-style')).length;
  document.querySelector('[data-style-opt="material"]').click();
  out.push('styleVisualBeforeCtl=' + (document.documentElement.dataset.style==='material' &&
    window.__calls.filter(c=>c.includes('set-ui-style')).length===styleCalls351));
  await sleep(400);
  out.push('styleCtlAfterPaint=' + (window.__calls.filter(c=>c.includes('set-ui-style material')).length>=1));
  const matBefore = getComputedStyle(document.body,'::before');
  out.push('materialLayerReduced=' + (matBefore.willChange==='transform'));
  out.push('materialMeltTiming=' + (getComputedStyle(document.querySelector('.hero'),'::before').animationDuration==='19s' && getComputedStyle(document.querySelector('.hero'),'::after').animationDuration==='24s'));
  document.querySelector('[data-style-opt="titan"]').click(); await sleep(150);
  out.push('titanMeltTiming=' + (document.documentElement.dataset.style==='titan' && getComputedStyle(document.querySelector('.card'),'::before').content==='none' && getComputedStyle(document.querySelector('.card')).backgroundImage.includes('radial-gradient') && getComputedStyle(document.querySelector('.card')).backgroundImage.includes('linear-gradient(90deg') && !getComputedStyle(document.querySelector('.card')).backgroundImage.includes('repeating') && getComputedStyle(document.querySelector('.actions button')).borderTopColor==='rgba(0, 0, 0, 0)'));
  const fourCard=document.querySelector('.choice'), fourBefore=getComputedStyle(fourCard,'::before'), fourAfter=getComputedStyle(fourCard,'::after');
  // v3.60 以 Young 上传的 v3.57 为准：四卡片光影保持去除状态，不擅自恢复
  out.push('titanFourCardsV357=' + (fourBefore.content!=='none' || fourAfter.content!=='none'));
  applyStyle('glass', false); await sleep(100);
  out.push('glassBlurReduced=' + (getComputedStyle(document.querySelector('nav')).backdropFilter.includes('blur(8px)')));
  document.querySelector('[data-page="settings"]').click(); await sleep(200);
  document.querySelector('[data-color-pick="accent"]').click(); await sleep(200);
  const colorCalls351 = window.__calls.filter(c=>c.includes('set-ui-colors')).length;
  document.querySelector('#palette-accent .swatch[data-color-val="#0f9d63"]').click();
  out.push('colorVisualBeforeCtl=' + (getComputedStyle(document.documentElement).getPropertyValue('--pink').trim()!=='' &&
    window.__calls.filter(c=>c.includes('set-ui-colors')).length===colorCalls351));
  await sleep(400);
  out.push('colorCtlAfterPaint=' + (window.__calls.filter(c=>c.includes('set-ui-colors')).length>colorCalls351));
  document.querySelector('[data-page="home"]').click(); await sleep(150);
  document.querySelector('#btnResponsePick').click();
  out.push('responseCapsuleOpen=' + document.querySelector('#responseMenu').classList.contains('open'));
  // v3.60 胶囊展开文字不重合：文档流内展开 + 选项矩形两两不相交
  const _rects=[...document.querySelectorAll('#responseMenu .pickopt')].map(e=>e.getBoundingClientRect());
  let _overlap=false;
  for(let i=0;i<_rects.length;i++)for(let j=i+1;j<_rects.length;j++){
    const a=_rects[i],b=_rects[j];
    if(Math.min(a.right,b.right)-Math.max(a.left,b.left)>2 && Math.min(a.bottom,b.bottom)-Math.max(a.top,b.top)>2)_overlap=true;
  }
  out.push('responseCapsuleNoOverlap=' + (!_overlap && getComputedStyle(document.querySelector('#responseMenu')).position==='static'));
  document.querySelector('[data-response="nodata"]').click();
  out.push('responseNodataInstant=' + (document.querySelector('#responseLabel').textContent.includes('空结果') &&
    document.querySelector('[data-response="nodata"]').classList.contains('active') &&
    !document.querySelector('#responseMenu').classList.contains('open')));
  await sleep(700);
  out.push('responseNodataCtl=' + window.__calls.some(c=>c.includes('set-response nodata')));
  out.push('responseSevenOptions=' + (document.querySelectorAll('[data-response]').length===7 &&
    ['zero','nxdomain','refused','drop','localhost','servfail','nodata'].every(m=>document.querySelector('[data-response="'+m+'"]'))));
  for (const m of ['refused','drop','localhost','servfail','nxdomain']) {
    document.querySelector('#btnResponsePick').click();
    document.querySelector('[data-response="'+m+'"]').click(); await sleep(500);
  }
  out.push('responseAllModesCtl=' + ['refused','drop','localhost','servfail','nxdomain'].every(m=>
    window.__calls.some(c=>c.includes('set-response '+m))));
  document.querySelector('#btnResponsePick').click();
  document.querySelector('[data-response="zero"]').click(); await sleep(700);
  out.push('responseZeroRestored=' + (document.querySelector('#responseLabel').textContent.includes('返回假地址') &&
    window.__calls.some(c=>c.includes('set-response zero'))));
  // v3.52 异步桥：慢 status 在途时点击不排队、回调清理/重复/超时/异常
  out.push('asyncExecThreeArgs=' + (window.__execArgCounts.length>0 && window.__execArgCounts.every(n=>n===3)));
  window.__slowStatus = true;
  const slowRefresh = refresh(false, true);
  const clickT0 = performance.now();
  document.querySelector('[data-page="settings"]').click();
  const clickMs = performance.now() - clickT0;
  out.push('clickDuringSlowStatus=' + (active('#page-settings') && clickMs < 50));
  out.push('clickQueueMs=' + Math.round(clickMs));
  document.querySelector('[data-page="home"]').click();
  await slowRefresh; window.__slowStatus = false;
  let dupName='';
  const dupBridge={exec:(cmd,opt,cb)=>{dupName=cb; window[cb](0,'first',''); window[cb](0,'second','');}};
  const dupRes=await window.__execBridge(dupBridge,'x',1000);
  out.push('execDuplicateIgnored=' + (dupRes.stdout==='first' && !(dupName in window)));
  let timeoutName='', timeoutRejected=false;
  const timeoutBridge={exec:(cmd,opt,cb)=>{timeoutName=cb;}};
  try { await window.__execBridge(timeoutBridge,'x',20); } catch(e){ timeoutRejected=true; }
  out.push('execTimeoutCleanup=' + (timeoutRejected && !(timeoutName in window)));
  let throwName='', throwRejected=false;
  const throwBridge={exec:(cmd,opt,cb)=>{throwName=cb; throw new Error('bridge boom');}};
  try { await window.__execBridge(throwBridge,'x',1000); } catch(e){ throwRejected=true; }
  out.push('execThrowCleanup=' + (throwRejected && !(throwName in window)));
  const apatchBridge={exec:(cmd,opt,cb)=>window[cb]('{"ok":true}')};
  const apatchRes=await window.__execBridge(apatchBridge,'x',1000);
  out.push('apatchCallbackCompat=' + (apatchRes.code===0 && apatchRes.stdout.includes('ok')));
  localStorage.setItem('ml-last-status', JSON.stringify(Object.assign({}, state,
    {running:true, ready:true, version:'v3.52', block_quic:1})));
  out.push('cachedStatusFirst=' + (loadCachedStatus() &&
    document.querySelector('#btnToggle').textContent === '停止' &&
    document.querySelector('#swQuic').checked &&
    document.querySelector('#statusUpdating').textContent.includes('上次状态')));
  document.title = 'RESULT ' + out.join(' ');
}, 100);
</script></body>'''
s = s.replace('</body>', test)
open(sys.argv[2], 'w').write(s)
PYEOF
out=$("$CHROME" --no-sandbox --disable-gpu --virtual-time-budget=180000 \
  --dump-dom "file://$T/webui_test.html" 2>/dev/null | grep -o '<title>[^<]*</title>')
echo "$out"
rm -rf "$T"
for want in 'appsInstant=true' 'apps=true' 'labelShown=true' 'pkgShown=true' 'iconSrc=true' 'iconFallback=true' 'searchByLabel=true' 'searchByPkg=true' 'settings=true' 'home=true' 'btnOrder=btnToggle,btnSync,btnCustomEntry' 'startToast=已启动' 'toggleShowsStop=true' 'toggleShowsStart=true' \
            'stopToast=已停止' 'syncBtnDefaultNoHighlight=true' 'syncBtnHighlightDuringSync=true' 'syncBtnRestoredAfterSync=true' 'navEnabledDuringSync=true' 'appsDuringSync=true' \
            'quicCall=true' 'settingsDuringSlowStatus=true' 'consoleLogs=true' 'consoleTime=true' 'topShown=true' 'topOrder=true' 'profileFull=true' 'profileLight=true' 'scopeApps=true' 'scopeGlobal=true' 'customPage=true' 'quickBlack=true' 'quickWhite=true' 'customCountShown=true' 'customFilterWhite=true' 'customFilterBlack=true' 'customSearchNone=true' 'customSearchHit=true' 'customDeleted=true' 'customClearBtns=true' 'customClearCancel=true' 'customCleared=true' 'customClearRestored=true' 'customClearToast=true' 'netDefaultLabel=true' 'netOptionsOpen=true' 'netMobileCall=true' 'netMobileLabel=true' 'netMobileActive=true' 'netBothLabel=true' 'optimisticSwitch=true' 'optimisticToggle=true' 'rollbackSwitch=true' 'autostartSwitch=true' 'diagApi=true' 'diagServiceLog=true' 'diagAutostart=true' 'diagWatchdog=true' 'diagCopy=true' 'diagCopyToast=true' 'diagLatestFirst=true' 'logCopy=true' 'logCopyToast=true' 'logCopyRestored=true' 'addSourceCall=true' 'addSourceCleared=true' 'styleDefaultGlass=true' 'styleLabelDefault=true' 'styleMenuOpen=true' 'styleMenuClosed=true' 'styleLabelMaterial=true' 'style_jade=true' 'style_material=true' 'style_titan=true' 'style_miuix=true' 'style_aurora=true' 'style_glass=true' 'style_terminal=true' 'style_newspaper=true' 'style_hud=true' 'style_amp=true' 'style_bento=true' 'styleCtlCall=true' 'mpSwitchOn=true' 'dohSwitchOn=true' 'issueReceiptShown=true' 'selfcheckShown=true' 'issueDialogOpen=true' 'noPrimaryClass=true' 'allButtonsPressedRule=true' 'btnGroupSameColor=true' 'issueDialogInstant=true' 'issueNoCollectOnClick=true' 'issueCollectOnSend=true' 'navFixed=true' 'navCompact=true' 'navCentered=true' 'settingIcons=true' 'colorRows=true' 'paletteOpen=true' 'colorOnApplied=true' 'colorOnLabel=true' 'colorPersist=true' 'colorCtlCall=true' 'colorContrastGuard=true' 'ambientGlowVar=true' 'ambientLayerFixed=true' 'btnColorApplied=true' 'btnColorText=true' 'btnColorOnButton=true' 'ctlTimeouts=true' 'refreshInterval=true' 'dirtyPreserved=true' 'rollbackBtnEnabled=true' 'rollbackCall=true' 'rollbackToast=true' 'issuePrivacyShown=true' 'issueCopyOnly=true' 'diagCopyFailHonest=true' 'logCopyTruncatedHonest=true' 'saveBtnPressing=true' 'saveBtnRestored=true' 'appsCacheNoRerun=true' 'iconCacheCapped=true' 'uiStyleRestored=true' 'privateDnsWarn=true' 'versionFromCtl=true' 'scopeEmptyWarn=true' 'pressContrastAllStyles=true' 'pressNoImportant=true' 'btnColorNavOnly=true' 'choiceAmbientBadge=true' 'choiceOldStyleRestored=true' 'switchFlipBackSync=true' 'switchFlipBackFinal=true' 'switchFlipBackCtl=true' 'toggleBackSync=true' 'toggleNotDisabledPending=true' 'toggleBackFinal=true' 'scopeOptimisticSync=true' 'scopeNotDisabledPending=true' 'scopeBackSync=true' 'scopeBackFinal=true' 'profileFullOptimisticSync=true' 'profileFullAfterSync=true' 'styleRapidVisualSync=true' 'styleRapidCtlCoalesced=true' 'newspaperMenuReadable=true' 'hudCardNotClipped=true' 'terminalNoBrackets=true' 'floatMarkCard=true' 'floatSwitches=true' 'cleanBrowseCard=true' 'cleanHideRevoke=true' 'singleSyncBtn=true' 'noForceSkipBtn=true' 'settingsRepeatNoCtl=true' 'customRepeatNoCtl=true' 'cachedStatusFirst=true' 'adCleanUnderGlobal=true' 'styleVisualBeforeCtl=true' 'styleCtlAfterPaint=true' 'materialLayerReduced=true' 'materialMeltTiming=true' 'titanMeltTiming=true' 'titanFourCardsV357=true' 'glassBlurReduced=true' 'colorVisualBeforeCtl=true' 'colorCtlAfterPaint=true' 'responseCapsuleOpen=true' 'responseCapsuleNoOverlap=true' 'responseNodataInstant=true' 'responseNodataCtl=true' 'responseZeroRestored=true' 'responseSevenOptions=true' 'responseAllModesCtl=true' 'asyncExecThreeArgs=true' 'clickDuringSlowStatus=true' 'execDuplicateIgnored=true' 'execTimeoutCleanup=true' 'execThrowCleanup=true' 'apatchCallbackCompat=true'; do
  case "$out" in *"$want"*) ;; *) echo "FAIL webui: missing $want"; exit 1 ;; esac
done
echo "WEBUI INTERACTION TESTS PASSED"

# My Love 去广告（young_hosts）

KernelSU / SukiSU / Magisk 模块：NFQUEUE 只拦截 DNS 的系统级去广告引擎。
单文件 C 守护进程（原始 netlink NFQUEUE，无 libnetfilter_queue 依赖），
规则本地合并去重，联网更新带 Ed25519 签名验签 + sha256 校验，
自定义黑白名单，全局 / 按应用范围，阻止 QUIC，
守护进程异常自动放行不断网。作者：My Love / Young（化名）。

## 特点
- 零挂载：不改 hosts、不 overlay、不改系统分区、不用 VPN/Zygisk/注入
- 省电：只有 DNS 包进用户态，epoll 事件驱动，无轮询无 wakelock
- 规则去重：跨源重复只留一条，后缀最小化（子域名冗余剔除）
- 双档规则：轻量（去广告 hosts 种子 13,209 条，离线零流量）/ 全量（多源合并约 23.7 万条）
- 更新：自有服务器清单签名验签优先，无变化不下载规则包；自动更新网络三选一（仅 WiFi / 仅流量 / WiFi+流量，默认仅 WiFi）；上游 HTTPS 回退，失败保留旧规则
- 可选开关（默认关）：阻止 DoT（会断私人 DNS）、TCP DNS 严格模式
- 误杀排查：WebUI 域名测试查命中规则并一键加白；首页拦截 Top 域名
- 防无法开机：无 post-fs-data，iptables 只在 boot_completed 后下发
- 模块本身不设 updateJson 自动更新通道（未签名 HTTP 更新包有篡改风险），新版本手动刷包

## 已知盲区（共同上限）
只拦普通 DNS（53 端口）：DoH、VPN 隧道内 DNS、热点转发 DNS 拦不到；
DoT 私人 DNS 默认不拦（可开开关，代价是断私人 DNS）；
按应用范围对系统代查（netd）的 DNS 可能不生效，全局模式最可靠。

## 构建
仓库内独立构建，不依赖仓库外路径。需要 zig 0.13.0（固定版本，
build.sh 会校验版本号与 zig 二进制 sha256）放到 `tools/zig/`，
或设置 `ZIG=` 环境变量；种子规则源在 `data/seed_source.txt`：
```sh
./build.sh          # 交叉编译静态 aarch64 引擎 + 生成种子规则（校验条数）
./tests/run_all.sh  # 单元测试 + 脚本模拟测试
```

## 目录
- `src/engine.c` 引擎源码（单文件）
- `module/` 模块文件（脚本、WebUI、种子规则、说明/对比/救砖文档）
- `data/seed_source.txt` 轻量档种子规则源清单（17,129 条）
- `tests/` 单元与脚本测试
- `server/` 规则服务器部署包（manifest + rules.txt.gz + 部署脚本）
- `NOTICE` 第三方规则源署名与许可证（再分发必读）

## 许可证
自有代码 GPL-3.0-or-later，见 LICENSE。
规则数据逐源许可证与署名见 NOTICE：去广告 hosts 与
AdGuard DNS filter 为 GPL-3.0，anti-AD 为 MIT，
Magisk 安装模板为 GPL-3.0。再分发合并规则（含自有服务器
下载与模块 zip）须同时满足各源条款并随附 LICENSE 与 NOTICE。

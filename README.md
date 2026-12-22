# My Love 去广告（young_hosts）

KernelSU / SukiSU / Magisk 模块：NFQUEUE 只拦截 DNS 的系统级去广告引擎。
单文件 C 守护进程（原始 netlink NFQUEUE，无 libnetfilter_queue 依赖），
规则本地合并去重，联网更新带 sha256 校验，自定义黑白名单，
全局 / 按应用范围，阻止 QUIC，守护进程异常自动放行不断网。

## 特点
- 零挂载：不改 hosts、不 overlay、不改系统分区、不用 VPN/Zygisk/注入
- 省电：只有 DNS 包进用户态，epoll 事件驱动，无轮询无 wakelock
- 规则去重：跨源重复只留一条，后缀最小化（子域名冗余剔除）
- 双档规则：轻量（去广告 hosts 种子 13,209 条，离线零流量）/ 全量（多源合并约 23.7 万条）
- 更新：自有服务器清单 + 哈希校验优先，无变化不下载规则包；仅 WiFi 自动更新（默认开）；上游回退，失败保留旧规则
- 防无法开机：无 post-fs-data，iptables 只在 boot_completed 后下发

## 构建
需要 zig 0.13.0 放到 `tools/zig/`（或设置 `ZIG=` 环境变量）：
```sh
./build.sh          # 交叉编译静态 aarch64 引擎 + 生成种子规则
./tests/run_all.sh  # 单元测试 + 脚本模拟测试
```

## 目录
- `src/engine.c` 引擎源码（单文件）
- `module/` 模块文件（脚本、WebUI、种子规则）
- `tests/` 单元与脚本测试
- `server/` 规则服务器部署包（manifest + rules.txt.gz + 部署脚本）

## 许可证
GPL-3.0-or-later，见 LICENSE。规则数据来自去广告 hosts、
anti-AD、AdGuard DNS filter，版权归各自项目。

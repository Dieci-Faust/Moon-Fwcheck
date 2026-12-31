# 离线防火墙场景

在仓库根目录执行 `python3 scripts/check_examples.py`，一次回放七条示例路径，另做 12 次规则修改对照。可加 `--target native` 或 `--release`。只想查看单条路径时，下面的 `moon run` 命令无需 Python。所有文件均供离线测试，其中包含刻意保留的配置错误，请勿将其加载至主机。

| 规则文件 | 追踪条件 | 预期结果 | 检查重点 |
|---|---|---|---|
| [ai-order.v4](ai-order.v4) | INPUT，TCP/6379 | 第 6 行 ACCEPT | 后置 DROP 被遮蔽，另有冗余放行。 |
| [dual-stack.v4](dual-stack.v4) | INPUT，网段外的 TCP/22 | 第 3 行默认 DROP | 仅允许样例管理网段。 |
| [dual-stack.v6](dual-stack.v6) | INPUT，IPv6 TCP/22 | 第 6 行 ACCEPT | IPv6 漏掉来源限制，触发 FW007。 |
| [ufw.v4](ufw.v4) | INPUT，eth0，TCP/22 | 第 3 行默认 DROP | 子链返回后继续记录 LOG。 |
| [ufw.v4](ufw.v4) | INPUT，eth0，TCP/443 | 第 14 行 ACCEPT | 行首计数器与 multiport。 |
| [docker-bridges.v4](docker-bridges.v4) | FORWARD，br-app → br-db，TCP/5432 | 第 24 行 DROP | 用户链返回，后续隔离链拒绝跨桥流量。 |
| [docker-bridges.v4](docker-bridges.v4) | FORWARD，eth0 → br-app，TCP/8080 | 第 12 行 uncertainMatch | 缺少连接状态，退出 3，报告无 verdict。 |

## 只改第 6 行，哪些包会受影响？

脚本在内存里生成 [ai-order.v4](ai-order.v4) 的三个版本，原文件保持不变。A 保留原来的 `22,443,6379`，B 改成 `22,443`，C 只保留 `--dport 443`。每版都从管理网段外的 `203.0.113.9` 测试 Redis、HTTPS 和 SSH，再从管理网段内的 `192.0.2.10` 测一次 SSH。

B 已经挡住 Redis，但网段外的 SSH 仍会放行。C 才让第 8 行的管理网段限制生效。三版的 HTTPS 都应放行。确定的 `DROP` 和 `ACCEPT` 默认都返回退出码 0，所以脚本还会核对裁决、命中行和静态诊断的关联行。

如果再把 C 的管理网段收窄为 `192.0.2.10/32`，四个包的结果都不变。用[范围变化演示](range-demo/README.md)检查另外 255 个来源，或直接查看[完整范围报告](range-demo/reports/ssh.json)。

直接比较 A 和 [C](compare/after.v4) 时，用[同一份查询列表](compare/packets.json)回放四个包。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

[双版本验收样例](../docs/m8a.md)可用 `python3 scripts/check_m8a.py --release` 复跑。脚本核对 C 只修改了第 6 行，逐包比较链、事件、动作和结束方式，忽略只影响行号的注释，还会检查任一侧未裁决时的停止原因。

从当前源码运行 [`compare-range`](../docs/m12.md#m123-命令行与-json)，比较同一对规则在[指定范围](compare/range.json)内的最终动作。预期退出 4。`cells[0]` 给出目的端口 22 的两侧追踪，原规则第 6 行放行，修改版第 3 行默认丢弃。

```sh
moon run cmd/main -- compare-range examples/ai-order.v4 examples/compare/after.v4 examples/compare/range.json
```

## 把入站网卡从精确名称改成前缀

[旧版](compare/eth0.v4)只允许来自 `eth0` 的 TCP 22，[新版](compare/eth-prefix.v4)改成 `eth+`。[从 eth1 查询](compare/eth1.json)端口 21–23，退出 4。`cells[1]` 中旧版按第 2 行丢弃，新版命中第 3 行放行。将 `inIface` 改成 `eth0`，两版在这三个端口上的裁决相同，退出 0。见[回放与限制](../docs/m15.md)。

```sh
moon run cmd/main -- compare-range examples/compare/eth0.v4 examples/compare/eth-prefix.v4 examples/compare/eth1.json
```

## 排除子网和端口后，哪些裁决变了？

把上例的 [`eth+` 规则](compare/eth-prefix.v4)换成[排除条件](compare/exclusions.v4)，在 `eth1` 上检查[八个来源和四个目的端口](compare/exclusions.json)。这条演示规则会意外扩大放行范围，请仅用于离线检查。

```sh
moon run cmd/main -- compare-range examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/compare/exclusions.json
```

预期退出 4。`cells[3]` 和 `cells[11]` 显示 TCP 24 新增放行，`cells[5]` 显示 `192.0.2.2/31` 的 TCP 22 改为丢弃。见[两种变化的回放](../docs/m15.md#m152-地址与端口排除)。

## 同为 53 端口，UDP 和 TCP 是否一起改变？

[旧版](compare/dns-before.v4)与[新版](compare/dns-after.v4)的第 3 行相同，第 4 行把 UDP 53 的来源从 `192.0.2.0/31` 扩到 `192.0.2.0/30`。在两份查询中只改变 `proto`。

```sh
moon run cmd/main -- compare-range examples/compare/dns-before.v4 examples/compare/dns-after.v4 examples/compare/dns-udp.json
moon run cmd/main -- compare-range examples/compare/dns-before.v4 examples/compare/dns-after.v4 examples/compare/dns-tcp.json
```

[UDP](compare/dns-udp.json) 退出 4，`cells[4]` 显示 `192.0.2.2` 和 `192.0.2.3` 新增放行。[TCP](compare/dns-tcp.json) 退出 0，裁决相同。见[逐步回放](../docs/m16.md#回放-udp-53)。

## IPv6 转发时更改出接口

[旧版](compare/forward-before.v6)和[新版](compare/forward-after.v6)只改了第 7 行的出接口条件。用[转发查询](compare/forward.json)检查从 `lan0` 到 `wan0` 的 UDP 52–54。

```sh
moon run cmd/main -- compare-range examples/compare/forward-before.v6 examples/compare/forward-after.v6 examples/compare/forward.json --family ipv6
```

预期退出 4。`cells[1]` 中 UDP 53 由放行改为丢弃，52 和 54 仍丢弃。见[双侧回放和预算边界](../docs/m18.md#回放转发差异)。

## UFW 规则移除 RELATED

[旧版](compare/ufw-before.v4)和[新版](compare/ufw-after.v4)在第 5 行的状态列表不同。用当前源码对 [`RELATED` 查询](compare/ufw-related.json)运行下面的命令。

```sh
moon run cmd/main -- compare-range examples/compare/ufw-before.v4 examples/compare/ufw-after.v4 examples/compare/ufw-related.json
```

预期退出 4。`cells[0]` 覆盖 TCP 80–81，原来在用户链放行，现在按 `INPUT` 默认策略丢弃。改查 `NEW` 或 `ESTABLISHED` 均退出 0。见[三状态对照与双侧回放](../docs/m19.md)。

## IPv6 的 SSH 来源限制

对比[原规则](dual-stack.v6)和[限制 SSH 来源后的规则](compare/ssh-limited.v6)，用[一个 `/63`](compare/ssh-ipv6.json)同时检查管理网段和相邻网段。

```sh
moon run cmd/main -- compare-range examples/dual-stack.v6 examples/compare/ssh-limited.v6 examples/compare/ssh-ipv6.json --family ipv6
```

预期退出 4。只有 `2001:db8:0:1::/64` 的 TCP 22 从放行变为丢弃。见[格号 3 的两侧回放](../docs/m16-ipv6.md#回放-ipv6-ssh-变化)。

## 复现命令

添加 `--format json` 可以从 JSON 的 `traces[0].packet` 查看规范化的五元组。只改变目的端口或接口，可以对照逐步路径。

```sh
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
moon run cmd/main -- trace examples/dual-stack.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 22
moon run cmd/main -- trace examples/dual-stack.v6 --family ipv6 --src 2001:db8:1::9 --dst 2001:db8::20 --proto tcp --sport 42000 --dport 22
moon run cmd/main -- trace examples/ufw.v4 --in-iface eth0 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 22
moon run cmd/main -- trace examples/ufw.v4 --in-iface eth0 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 443
moon run cmd/main -- trace examples/docker-bridges.v4 --chain FORWARD --in-iface br-app --out-iface br-db --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 5432
moon run cmd/main -- trace examples/docker-bridges.v4 --chain FORWARD --in-iface eth0 --out-iface br-app --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 8080 --format json
```

## 入站首包路径

用 `v0.3.0` 的 `trace-path` 追踪[同一份规则](path/ingress.v4)中的[本机 SSH](path/local.json)与[转发到 8080](path/forward.json)。

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/local.json
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

本机包在第 8 行放行，共 3 步。转发包在第 3 行改写，在第 9 行放行，共 2 步。将任一查询的 `maxSteps` 减 1，路由仍已核对，但过滤表没有剩余步数。见[分段回放与停止原因](../docs/m8c.md)。两份查询均为单个对象，`verify` 另用单表要求数组。

## 来源与假设

- Docker 案例根据 [Moby #36151 的公开 iptables-save 记录](https://github.com/moby/moby/issues/36151) 中的双桥转发结构脱敏重建，保留用户链、两级隔离和连接状态判断。替换了网桥名、地址、端口、计数器和部分策略，增加了一个用户链拒绝条件，省去 NAT 与同桥放行分支。按 [Docker 的 iptables 说明](https://docs.docker.com/engine/network/firewall-iptables/) 理解转发顺序，测试从 `filter/FORWARD` 开始，使用该位置看见的地址。
- UFW 案例按 [ufw-framework 手册](https://man.archlinux.org/man/ufw-framework.8.en) 的规则顺序构造，保留前置检查、用户规则和后置日志三层。计数器与策略均为仿真。
- 双栈与规则重排案例为手工编写。两份双栈文件要分别指定地址族并比较输出。工具不会自动猜测两份规则的对应关系，也不会探测服务是否正在监听。

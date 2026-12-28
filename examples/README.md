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

直接比较 A 和 [C](compare/after.v4) 时，用[同一份查询列表](compare/packets.json)回放四个包。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

[双版本验收样例](../docs/m8a.md)可用 `python3 scripts/check_m8a.py --release` 复跑。脚本核对 C 只修改了第 6 行，逐包比较链、事件、动作和结束方式，忽略只影响行号的注释，还会检查任一侧未裁决时的停止原因。

从当前源码运行 [`compare-range`](../docs/m12.md#m123-命令行与-json)，比较同一对规则在[指定范围](compare/range.json)内的最终动作。预期退出 4。`cells[0]` 给出目的端口 22 的两侧追踪，原规则第 6 行放行，修改版第 3 行默认丢弃。

```sh
moon run cmd/main -- compare-range examples/ai-order.v4 examples/compare/after.v4 examples/compare/range.json
```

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

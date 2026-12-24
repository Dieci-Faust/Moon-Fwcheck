# Moon-Fwcheck 学习笔记 · 从四个包到一次评测

管理端还能连上 SSH，为什么一条缩小放行范围的改动会让检查失败？先猜一下，`192.0.2.10` 能代表 `192.0.2.0/30` 中的哪一个地址？

从 [v0.3.0 源码](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0)根目录运行下面的离线例子。只编辑副本，无需加载主机规则。准备好 [Wasm 附件](release.md)后，也可以把 `moon run cmd/main --` 换成 `moonrun main.wasm --`。

[M8 对比与追踪](#m8) · [M9 范围反例](#m9) · [M10.1 读懂分母](#m10) · [M1–M7 旧笔记](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/9c2bf21c380f800405921a0f27f9f39776c414a3/docs/security-learning-notes.md)

<a id="m8"></a>

## M8 · 同样是 ACCEPT，可以省掉路径吗？

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

看第 4 个包。两版都允许管理端 SSH。原版在[第 6 行](../examples/ai-order.v4#L6)就放行，根本没走到来源检查。改后要走到[第 8 行](../examples/compare/after.v4#L8)才放行。只保存最后的 `ACCEPT` 会丢失这次改动最重要的信息。整批有两次改判、一次路径变化、一次相同，`compare` 仍退出 0，因为比较已完成。

再看一条会改写目的地址的路径。

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

沿着 `nat.rewrite`、`routing`、`filter.packet` 读报告。原目的为 `198.51.100.9:443`，[第 3 行](../examples/path/ingress.v4#L3)将它改为 `198.51.100.20:8080`。过滤表看到的是新地址和端口，所以第 9 行的 8080 规则可以匹配。路由由[查询文件](../examples/path/forward.json)提供，结论只对这个前提成立。

<a id="m9"></a>

## M9 · 四项都通过，为什么还要拦下改动？

复制 [after.v4](../examples/compare/after.v4) 到根目录，命名为 `candidate.v4`。只把第 8 行的 `192.0.2.0/24` 改成 `192.0.2.10/32`。分开运行下面两条命令，第二条预期退出 4。

```sh
moon run cmd/main -- verify candidate.v4 examples/verify/requirements.json --fail-on error
moon run cmd/main -- verify candidate.v4 examples/verify/ranges.json --mode ranges --fail-on error
```

| 检查 | 结果 | 原因 |
|---|---|---|
| [四个具体包](../examples/verify/requirements.json) | 4 项满足 | 管理端用的是 `.10`，恰好保留了访问权 |
| [第一条范围要求](../examples/verify/ranges.json#L2) | `VIOLATED` | `/30` 覆盖 `.0`、`.1`、`.2`、`.3`。`.10` 一个也代表不了 |

报告中的 `checks[0].counterexample` 为 `0`，指向首个分区。取出其中的源地址 `192.0.2.0`，把这一包单独送回模拟器。

```sh
moon run cmd/main -- trace candidate.v4 --src 192.0.2.0 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 22 --max-steps 10000 --format json
```

这次第 8 行不匹配，最终落到第 3 行的默认 `DROP`。把副本改回 `/24`，两批验证都应退出 0。[手动门禁](m9.md#接入候选规则门禁)从受审版本取要求，候选只提供规则。检查失败时，先核实 `gate.json` 的候选提交，再按同一批要求重放反例。

<a id="m10"></a>

## M10.1 · 9 次调用里，正确了几次？

在含历史提交 `510dd4b` 的 Git 副本中运行 `python3 scripts/check_m10.py`。Windows 也可用 `python`。源码压缩包不含 Git 历史。

脚本排除了 9 个家族的 12 份开发文件，再用已知输入演练统计。结果为 6 次 `ACCEPT`、2 次 `DROP` 和 1 次未判定，真实内核观测为 0。**8 是模型给出明确裁决的次数。** 要数出其中正确的次数，还得知道对应的实测裁决。

因此可比率是 0/9。在可比样本中计算的可判定比例和已判定项正确率都没有分母，报告将它们保留为 `null`。即使把旧例改名再跑一遍，也没有增加独立证据。详见[初筛与统计口径](m10.md)。

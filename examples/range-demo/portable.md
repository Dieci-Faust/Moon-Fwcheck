# Moon-Fwcheck 范围报告示例包

这是 [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26) 的离线样例。可以直接查看各目录的 `report.json`，或用支持 P15 的 Playgrounds 扩展打开。无需加载主机规则。包内只含示例和证据，复算需另备 [Moon-Fwcheck CLI](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/b52bb1b7144af975547a2060c005b03c9b79d917)。

| 目录 | 新增放行 | 收回放行 | 动作未变 | 未知 |
|---|---:|---:|---:|---:|
| ssh | 0 | 255 | 1 | 0 |
| ports-12 | 0 | 0 | 6 | 26 |
| ports-13 | 2 | 0 | 6 | 24 |
| ports-41 | 6 | 2 | 24 | 0 |
| ipv6-wide | 0 | 0 | 0 | 340282366920938463463374607431768211456 |

先看 `ssh/sampled.json`，四包均相同。再读 `ssh/report.json`，第 0 格与第 2 格合计 255 个来源失去放行。对照 `ports-13` 和 `ports-41`，两份报告首差都在格 3，只有后者能看到格 5 的收回放行。格号从 0 开始。这里按地址与端口组合计数，未知区域不参与放行变化统计。

## 用自己的 CLI 复算

在对应目录中用本机 CLI 路径替换下方的 `fwcheck`。前两条适用于 IPv4 范围示例。第三条在 `ipv6-wide` 运行。最后三条在 `ssh` 运行。

```sh
fwcheck compare-range before.v4 after.v4 query.json --partition global --family ipv4
fwcheck compare-range before.v4 after.v4 query.json --partition local --family ipv4
fwcheck compare-range before.v6 after.v6 query.json --partition global --family ipv6
fwcheck compare before.v4 after.v4 packets.json
fwcheck verify after.v4 ../verify/requirements.json --fail-on error
fwcheck verify after.v4 ../verify/ranges.json --mode ranges --fail-on error
```

范围比较发现差异时退出 4，尚未证实差异且有未知时退出 3。SSH 抽样和四包要求均退出 0，三条范围要求中第 1 条违反，退出 4。

`expected.json` 沿用源码仓 `examples/` 下的输入路径。按 `cases` 的键定位导出目录，`left` 和 `right` 对应 `before.v4`、`after.v4`（IPv6 用 `.v6`），`query` 对应 `query.json`。四包查询在 `ssh/packets.json`。两份独立要求在 `verify/`。从包根目录运行 `sha256sum -c SHA256SUMS.txt` 可按导出文件名检查原始字节。

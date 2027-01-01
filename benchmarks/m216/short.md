# M21.6 短输入的进程内解析

[驱动](short.mbt.in)在同一进程内反复调用 `parse_iptables_v4` 或 `parse_iptables_v6`。每次迭代先解析左侧原文，再解析右侧原文。两版都使用普通解析入口，单独测量逐行读取等解析器内部变化。若要评估准入共用标记、比较、输出与启动的合计成本，另看[第七轮与第八轮完整命令对照](../m215/performance.md)及[第八轮与第九轮完整命令对照](focus.md)。不能用两类时间相减推算启动耗时。

## 复跑

在含第七轮提交 [7502020](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/7502020a718ad2aa67239d0321726203fa510e0e) 的完整 Git 工作树中执行。使用 Python 3.10+、MoonBit、moonrun、本机 C 工具链和空闲机器。每次使用新目录。要复跑原报告中的候选，请在[升版前提交 85d12d7](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/85d12d785b3a4c9cba544c4ad84b0f8d381bfdcd) 的独立工作树运行。

```sh
python -IB -m unittest discover -s benchmarks/m216 -p test_short.py
python -IB benchmarks/m216/short.py prepare _build/short01 --candidate .
python -IB benchmarks/m216/short.py measure _build/short01
python -IB benchmarks/m216/short.py review _build/short01
```

工具冒烟使用另一目录，在 `measure` 命令末尾加 `--smoke`，随后照常 `review`。只测 2 轮、每例预热 1 次、正式循环 4 次。它能验证构建、调用、校验与复核流程，不生成性能汇总。

## 核对范围

- [脚本](short.py)按 [M21.3 的 12 例](../m213/edges.py)重建输入，对照[原始摘要](../m213/edges.json)。先按 UTF-8 解码并去掉开头的 BOM，保留 CRLF、引号、非 BMP 字符和非法词法等输入。两侧原文和地址族以相同方式嵌入两版驱动，计时不含字节解码。
- `source-baseline/` 和 `source-candidate/` 保留原 CLI 源码。`builds.json` 的 `originalSHA256` 绑定原始路径和按 LF 归一的内容，基线须匹配第七轮固定指纹。候选取自 `--candidate` 指定目录，包括尚未提交的改动。正式计量和复核都拒绝根包及其依赖 `internal/terminal` 完全相同的对照。只在 `baseline/` 和 `candidate/` 中将 `cmd/main/` 换成驱动，根包源码保持原样。`sourceSHA256` 绑定生成的构建源。记录 Native 和 Wasm 发布程序及 moonrun 的摘要。
- 正式对照 8 轮，每轮每后端相邻运行两版，轮换后端先后，起始案例依次偏移 0、3、6、9 位。每种偏移复现时对调先行版本。每个进程依次完成全部 12 例，每例在内层计时前预热 64 次，再用 MoonBit 单调时钟测 2,048 次双侧解析。共 32 个进程，786,432 次计时迭代。启动、预热和最终输出都在计时区外。
- 每次解析都用 `@bench.Bench.keep` 保留最新结果，并累加表数与诊断数的加权值。测量包含消费成本。按侧得分为表数加 31 倍诊断数，左右合计为左侧得分加 131 倍右侧得分。每例预热和正式循环分别核对期望总数。计时后额外解析一次，核对两侧原文及所有版本、后端和轮次的 `Debug` 表示。计数只能发现部分错误，另见[完整报告对照](../m215/verification.md)。
- `samples.json` 和 `raw/` 保留顺序、退出码、流摘要和每个进程的 stdout、stderr 原字节。保留整个目录，另存一份独立摘要。只对自己可信的构建执行 `measure`。`review` 不运行归档程序，从原件复核源码与驱动、程序摘要、顺序、预热与正式计数、结果和汇总。
- `summary.json` 中每例的 `baselineUs`、`candidateUs` 均为每次双侧解析的微秒数，取八轮中位数。`ratio` 先在每轮用候选耗时除以基线耗时，再取中位数。`higherPairs` 统计候选更慢的配对次数。`allCases` 是 12 例的中位比。五个 UFW 查询共用相同两份策略，普通解析不接收查询字段，故另报 `uniquePairs`。先按原文对和地址族分组，对组内各例的比值取中位数，再取 8 组等权中位数。两项汇总都不代表用户输入的实际分布。

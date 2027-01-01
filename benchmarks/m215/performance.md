# M21.5 生产树配对复验

比较第七轮 [7502020](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/7502020a718ad2aa67239d0321726203fa510e0e) 与待验收生产树的 Native、Wasm 发布版。两侧均由源码构建，不插桩。脚本从本地 Git 读取基线，核对 64 个 CLI 源文件的路径和 LF 归一化内容。组合摘要为 `494611ed980c059e8d1c192c8851b5a9b65e3241864c21e1ec42636120ebfdc6`。候选取自指定目录的实际文件，计入尚未提交的生产代码。

[M21.4](../m214/README.md) 的 Windows 和 Linux 记录属于第六轮基线及其隔离补丁。两个入口共享采集和复核代码，检查各自的来源。M21.5 在 `builds.json` 的基线条目绑定实验名、完整提交和源码摘要。正式采集拒绝同源、两端程序均相同、缺少候选源码或位置不平衡的对照。两轮的归档不能混用。

## 复跑

从含上述提交对象的 Git 工作树根目录运行。需 Python 3.10+、MoonBit、moonrun 和本机 C 工具链。Windows 可按[首次运行](../../agent.md#第一次运行)启用 MSVC。先跑离线测试并准备全新目录。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$env:PYTHONUTF8 = '1'
python -IB -m unittest discover -s benchmarks/m214 -v
python -IB -m unittest discover -s benchmarks/m215 -v
$run = '_build/m215-' + [guid]::NewGuid().ToString('N').Substring(0,8)
python -IB benchmarks/m215/run.py prepare $run --candidate .
```

核对输出的两份源码摘要及四个程序摘要。准备后保留 `baseline/`、`candidate/` 和 `builds.json`。若候选源码在准备后修改，另建目录重做准备。等其他构建和计时任务停止，串行执行以下命令。

```powershell
python -IB benchmarks/m215/run.py measure $run
python -IB benchmarks/m215/run.py review $run
```

只检查工具时，另建新目录执行同一条 `prepare`，再执行 `measure $run --smoke` 和 `review $run`。冒烟允许相同源码，仅含引号、UFW 中断和非法词法三个短例，零预热、两轮共 48 次。它没有正式分组汇总，不能用于性能结论。任一次采集后均保留原目录，包括失败记录，禁止在同处重新采集。

## 读数与复核

- [14 个大负载](../m212/cases.py)覆盖每侧 1,000、5,000、10,000 条的密集、通配、取反、共享链和两种万条预算中断。[12 个短例](../m213/edges.py)包括连接状态、IPv6、BOM、CRLF、引号和非法输入。每种输入按 Native、Wasm 和 global、local 分开配对，共 104 组。每组一轮预热、八轮正式配对，合计 1,872 次独立进程调用。每组在四个位置各经历一次基线先行和一次候选先行。
- 逐次对照同一输入和分区在两端、两版的 stdout、stderr 原始字节和退出码，含预热。再核对手算、归档摘要、覆盖与预算。万条取反在 8,020 步时 global 判定 36/64，local 判定 64/64。万条共享链在 20,026 步时两种分区各有 48 个未知点。两版仅在相同分区内比较耗时。RELATED 五步中断，六步才确认两包收回。
- `trial/medians.csv` 每组一行，分别给出两版耗时与峰值的最小、中位、最大值。重点看 `dense-1000`、`negated-1000`、`shared-10000` 和相应中断例。先在每轮以候选值除以基线值，再取八个比值的中位数。大于 1 表示开销升高。`nsHigherPairs` 与 `peakBytesHigherPairs` 分别统计变慢和峰值升高的配对次数。
- `trial/summary.json` 的 `groupMedians` 按后端分别汇总大负载 28 组和短例 24 组。`time` 和 `peak` 中的 `ratio` 为各组未舍入中位比的等权中位数。`higher` 与 `total` 按组计数，`higherPairs` 按配对计数。只统计正式轮。CSV 显示六位小数，精确复算用 `trial/samples.jsonl`。
- `review` 离线重建配对次序及输入，复核构建副本、两路原始流、退出码和各项汇总。归档时保留整个目录并另存独立清单。测量包含进程启动和管道读取，Windows 为进程峰值工作集，Linux 和 macOS 为子进程峰值 RSS。短例可能受启动顺序影响。进程峰值受运行时及垃圾回收影响。详见[采样与限制](../m214/README.md#配对及数据解释)。

## Linux Native 另测峰值

常规采样会受辅助进程自身峰值影响。需要单独观察小进程时，可在 Linux 上对自己刚构建并已通过 `review` 的正式目录用 [rss.py](rss.py) 重跑 Native。安装 GNU time 的位置须为 `/usr/bin/time`。在同一台机器、同一绝对目录执行。仅对本人可信的本地构建运行 `measure`。离线复核既有记录只运行 `review`，它不启动归档里的程序。

```bash
# run 是上一步 M21.5 正式试验目录，rss 须为新目录
rss="${run}-rss"
python3 -IB benchmarks/m215/rss.py measure "$run" "$rss"
python3 -IB benchmarks/m215/rss.py review "$run" "$rss"
```

脚本先复验正式目录，再从 `trial/samples.jsonl` 保留所有 Native 行及原顺序，核对本地命令、输入、退出码和两路原始字节。每次用 `/usr/bin/time --quiet -f %M -o FILE` 记录 KiB，换算成字节。16 次 `/usr/bin/true` 用作空命令对照，不从任何样本中扣除。共 936 次 CLI 调用，104 次预热排除在统计之外。按原始行号将每个采样与单次计量文件、同分区和同一轮的另一版对应。只比较峰值，时间仍以原试验为准。

新测目录的 `binding.json` 同时绑定正式采样和独立 RSS 采样的 SHA-256。复验须保留该文件。只有首次两批原件早于此功能，脚本按下方 `results.json` 的两组已知摘要配对核对。仅凭相同的输入顺序和输出无法区分这两批。

[第八轮结果](../../docs/m215.md#完整命令的性能)列出两批数据和局限。[汇总](results.json)中的 `helperSHA256` 绑定首次采集的本地辅助脚本。`rss.py` 可复核它的原始记录，另以第二批命令重跑验证。表中只使用原来两批的数据。

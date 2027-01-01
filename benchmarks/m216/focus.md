# M21.6 十例生产 CLI 对照

这项复验直接比较[第八轮最终生产树](../../docs/m215.md#数据与复核)和指定的候选树。第八轮未单独提交，必须从本地源码目录读取。按相对路径与 LF 归一化内容核对 64 件 CLI 生产文件，组合 SHA-256 为 `cec85d5ab1afcd281018cae78eebf9512cb1261188ceaed25205107e2df99cf2`。第七轮提交、第一批实验及其他源码均不能代用。候选目录须是这次要评估的源码，包含尚未提交的相关文件。两棵树分别构建 Native、Wasm 发布版，不加插桩。

## 操作

在主仓根目录执行，需要 Python 3.10+、MoonBit、moonrun 和 C 工具链。Windows 先按[首次运行](../../agent.md#第一次运行)启用 MSVC。若没有第八轮源码副本，使用[复建脚本](rebuild_r8.py)和[三文件逆向差异](r8.json)在新目录中生成。脚本按行从下往上还原 21 处差异，先核对第九轮源码指纹 `b7c5e79f3fcde8dd3d338835b2dc386c3bd0e464fab417f28fe2a87c6be4e058`，再核对第八轮指纹。只写独立目录，不修改输入。以后若源码有变化，应在本次验收的版本下复建。保留每次运行的整个目录，包括未通过的记录。

从 `v0.4.0` 运行时，脚本只对完整指纹 `b98f8198c2f882856091267ee7c106240d2f4ceba1711cde568de891b7375d09` 在内存中还原两处版本号，随后仍核对上述两轮指纹。下面的 `--candidate .` 测量当前源码。要精确复跑报告中的候选，请在[升版前提交 85d12d7](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/85d12d785b3a4c9cba544c4ad84b0f8d381bfdcd) 的独立工作树执行。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$env:PYTHONUTF8 = '1'
python -IB -m unittest discover -s benchmarks/m216 -p test_focus.py
$r8 = '_build/m216-r8-' + [guid]::NewGuid().ToString('N').Substring(0,8)
python -IB benchmarks/m216/rebuild_r8.py $r8
$run = '_build/m216-' + [guid]::NewGuid().ToString('N').Substring(0,8)
python -IB benchmarks/m216/focus.py prepare $run --baseline $r8 --candidate .
```

核对两份源码指纹、四个程序摘要。停止其他构建和计量，在空闲机器上分别运行以下命令。

```powershell
python -IB benchmarks/m216/focus.py measure $run
python -IB benchmarks/m216/focus.py review $run
```

仅验证工具时用全新目录，给 `measure` 加 `--smoke`。冒烟可用相同源码，零预热两轮共 48 次，沿用 M21.4 的引号、UFW 中断及词法错误三例。正式测量拒绝同源、两个后端都相同的构建，以及错误的轮数或调度。复核读取留存副本并重算预期，不执行归档里的程序。M21.4、M21.5 和本轮入口不能混用。

## 范围与解释

- [六个大例](../m212/cases.py)为 `dense-1000`、`negated-1000`、`shared-1000`、`shared-10000`、`shared-limited-10000`、`negated-limited-10000`。其中万条共享链在 20,026 步时保持 48 个未知点，万条取反在 8,020 步时全局判定 36/64、局部判定 64/64。
- [四个短例](../m213/edges.py)为 `edge-quoted`、`edge-ipv6`、`edge-ufw-limited`、`edge-invalid-lexer`，覆盖引号、IPv6、预算与拒绝路径。
- 十例各分全局、局部两个分区和 Native、Wasm 两个后端，共 40 组。每组预热一对，正式八对。每个位置各有一次基线先行和一次候选先行。包含预热的 720 次调用全部按相同输入与分区比较两版和两端的退出码及两路原始字节，再按手算和归档逐项复核。
- `builds.json` 保留源码和程序摘要，`trial/samples.jsonl` 记录逐次调用，`trial/raw/` 保留原始输出。`trial/medians.csv` 按组给出耗时、峰值和配对比。`trial/summary.json` 的 `groupMedians` 给出每端 12 组大负载和 8 组短例的中位比。每轮候选除以基线，先取组内八个比值的中位数，再取各组未舍入结果的等权中位数。大于 1 代表开销增加。统计不含预热。
- 测量完整进程，含启动、输入输出与管道读取。短例受启动和先行顺序影响。各平台峰值也受运行时及辅助进程影响。两轮的基线和输入集合均不同，不能直接将本轮十例百分比与上轮 26 例百分比相加或相减。

## Linux Native 峰值复验

在同一 Linux 机器的原绝对路径下，仅对自己刚构建的可信程序执行 `measure`。`run` 指上面已通过复核的正式目录，`rss` 须为新路径。需要 `/usr/bin/time`。

```bash
rss="${run}-rss"
python3 -IB benchmarks/m216/rss.py measure "$run" "$rss"
python3 -IB benchmarks/m216/rss.py review "$run" "$rss"
```

沿用[独立峰值采集方法](../m215/performance.md#linux-native-另测峰值)，保留正式目录中 360 次 Native 调用的相对顺序，排除 40 次预热后按组统计。16 个空命令单列。只复测峰值，保留原计时。复验必须保留 `binding.json`，其中同时绑定正式采样和独立峰值采样的 SHA-256。

# M21.4 生产候选的独立配对复验

基线是第六轮 `506d98343c54f8d5d1aa404cac4bbb635700e73e`。候选由[实测补丁](inspect.patch)从此提交复建。也可使用已核对来源的两组发布构建。沿用 [M21.2 大负载](../m212/cases.py) 与 [M21.3 短例](../m213/edges.py)，不向解析器写入试验代码。

## 第七轮正式测量

[Ubuntu 实测与限制](../../docs/r7-linux.md#m214-时间与峰值) · [Linux 104 组](linux-01.csv) · [独立 RSS 复验及摘要](linux.json)。使用与下方第三批相同的运行位置和版本顺序。大负载每组的配对中位数均降低，短例 16/48 组变慢，独立 GNU time 复测确认万条共享链局部 Native 峰值上升 4.03%。

**2027-01-01 UTC，Windows 11 x64。保留隔离候选。** 第六轮和 [M21.4 同步回调](../../docs/m214.md)各构建一套 Native 和 Wasm 发布程序。每次在独立目录串行运行，三批复用同一组程序。共 4,784 次调用，分区相同时，所有原始输出、诊断及退出码一致。两套构建各 64 份 CLI 源文件，仅解析器和准入适配器不同。现有公开接口检查仍会拒绝新增的根包声明。

[工具链、输入版本、程序和记录摘要](windows.json) · [第一批 1,456 次](windows-01.csv) · [第二批 1,456 次](windows-02.csv) · [第三批 1,872 次](windows-03.csv)

每批含一轮预热。表中先对每种输入、后端和分区，逐轮以候选耗时除以基线耗时，取正式轮次的中位数。再按后端和输入长度，对各组的中位比等权取中位数。百分比负值表示耗时下降。首两批各六轮，第三批八轮并平衡位置。数字来自未舍入比值，CSV 每项展示六位小数。摘要按 LF 核对 CSV，原始采样文件单独按原始字节核对。

| 负载 | 组合数 | 第一批 | 第二批 | 第三批 | 第三批较慢组数 | 第三批峰值升高组数 |
|---|---:|---:|---:|---:|---:|---:|
| Native，千至万条 | 28 | −16.85% | −19.31% | −18.65% | 0 | 3 |
| Wasm，千至万条 | 28 | −11.77% | −12.57% | −12.45% | 0 | 9 |
| Native，短例 | 24 | +2.16% | +2.84% | −1.15% | 10 | 3 |
| Wasm，短例 | 24 | −0.39% | −1.16% | −1.04% | 8 | 0 |

- **收益。** 三批中 56 个大负载组合的配对中位比均低于 1。逐次看仍有 27/1,120 对较慢。第三批局部分区下，万条取反的 Native 与 Wasm 耗时分别降低 21.70%、16.70%，万条共享链分别降低 11.77%、7.89%。结果是本机完整 CLI 耗时，不能外推为词法分析函数的耗时降幅。
- **短例。** 三批各有 25、24、18 组变慢，7 组连续三批变慢。前两批运行位置与版本顺序相关。第三批每个位置都交换了两版的先后，但同一轮内同一后端的次序仍相同。第三批 Native 短例按基线先行和候选先行分别汇总全部配对，中位比为 0.945 和 1.052。消除的扫描工作较少，进程启动与相邻调用仍可能主导波动。现有测量无法单独归因。
- **内存。** 大负载三批分别有 14、13、12 组峰值升高，11 组连续三批升高。Wasm 千条密集和取反样例的两个分区，在三批各 20 对中每对均增加。第三批四组配对中位增幅 4.84%–6.13%。万条共享链局部 Wasm 峰值中位数为 66.93→67.19 MiB。同步检查时仍需保留词法缓冲区。进程峰值工作集还包含运行时和垃圾回收的影响，当前数据不能区分它们的贡献。
- **复验。** 完整原始流、输入、构建副本和样本留在本机 `_build/r7-kickoff-20270101/paired-01` 至 `paired-03`。各批的 `review` 和独立重算均通过。保留旧原件与早期探针，未将绝对耗时设为 CI 门槛。

## 先核对语义

每个用例固定 `before.v4`、`after.v4`、`range.json` 三个文件名。对每种分区，基线与候选在 Native 和 Wasm 上的所有运行（含预热）必须逐字节给出相同 stdout、stderr 和相同退出码。每个分区还要符合已有手算及归档，避免两版同时出错。检查依据包括以下反例。

- 万条取反共 8,020 步时，global 判定 36/64，local 判定 64/64。比较同一分区内两版的耗时，不能拿两种覆盖量相异的记录宣称提速。
- 万条共享链共 20,026 步时，各有 48 个未知点。中断不得改变停止位置、归因或费用。
- UFW 的 RELATED 在 5 步时右侧中断，6 步时两包均证实收回。缺状态时零步、两包均未知。非法输入比较两侧诊断的原始字节与顺序，退出 2。
- 还包括每侧 1,000、5,000、10,000 条规则的密集与通配输入、带 BOM、CRLF 与引号的规则及 IPv6 地址族。

## 复跑

从仓库根目录运行 Python 3.10 以上版本。Native 需要本机 C 工具链，Windows 可按[首次运行](../../agent.md#第一次运行)配置。保留第六轮的 Git 提交对象，先按[候选说明](../../docs/m214.md)从基线复建两个独立目录。以 `original/` 为基线，`candidate/` 为候选。主仓准备 `v0.3.9` 时修改了版本号，两处版本信息均计入源码摘要。请核对[两份实测摘要](../../docs/m214.md#从第六轮复建)，不要用当前主树替代任一侧。以下 PowerShell 示例为每次试验新建目录。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$env:PYTHONUTF8 = '1'
$id = [guid]::NewGuid().ToString('N').Substring(0,8)
$pair = "_build/pair-$id"
$run = "_build/m214-$id"
python -B benchmarks/m214/candidate.py $pair
$base = "$pair/original"
$candidate = "$pair/candidate"
python -B -m unittest discover -s benchmarks/m214 -v
python -B benchmarks/m214/run.py prepare $run --baseline $base --candidate $candidate
```

[构建阶段](../m212/stage.py)在新目录分别执行两端的 `moon build cmd/main --target TARGET --release --output-json`。沿用原基准的生产代码集合，含 `moon.mod`、根包、`cmd/main` 与 `internal` 的直接子包，去除测试，统一源文件 CRLF 为 LF。每套保留源码副本、路径与内容的组合摘要、二进制以及摘要。源代码模式下，第六轮的基线指纹为 `905fd4c87ca8b8f0a153cc773dd116d4fb63a1216dc02244cae47bc98f2af1dd`。正式运行拒绝错误的基线源码、相同的两套源码或完全相同的两组二进制。

也可单独或同时以两份预先构建的程序替代源码，先后参数为 Native 和 Wasm。此模式把指定程序拷入隔离目录，`sourceSHA256` 留空。工具链为本次运行主机采集值，无法单凭二进制验证其源码、构建选项或编译器版本。应另核验来源、确认 release、未插桩且未改变诊断输出。受信任的程序才适合执行。

```powershell
$other = '_build/m214-bin-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$a = (Get-Content -Raw "$run/builds.json" | ConvertFrom-Json).builds.baseline.files
$b = (Get-Content -Raw "$run/builds.json" | ConvertFrom-Json).builds.candidate.files
python -B benchmarks/m214/run.py prepare $other --baseline-bin "$run/$($a.native)" "$run/$($a.wasm)" --candidate-bin "$run/$($b.native)" "$run/$($b.wasm)"
python -B benchmarks/m214/run.py measure $other --smoke
python -B benchmarks/m214/run.py review $other
```

`--smoke` 仅用带引号的规则、中断的 UFW 以及非法词法三个短例，零预热、两轮，共 48 次。该模式可使用相同源码构建对照，不评估性能。不要在做完冒烟检查的同一目录启动正式计时。

待所有并发构建及其他计时任务停止，再使用做过准备但未开始采集的 `$run`。

```powershell
python -B benchmarks/m214/run.py measure $run --warmups 1 --rounds 6
python -B benchmarks/m214/run.py review $run
```

第三批的复现命令如下。使用同一份准备结果时，在计时前将完整的构建目录复制到三个新位置，各目录保留相同的程序、源码及 `builds.json`，不得复制此前记录的 `trial/`。也可用同一组源码重新执行 `prepare`，并单独记录重建的程序摘要。

```powershell
# 从上面 prepare 开始，在首次 measure 之前操作
$third = "$run-balanced"
Copy-Item -LiteralPath $run -Destination $third -Recurse -ErrorAction Stop
python -B benchmarks/m214/run.py measure $third --balance-slots --warmups 1 --rounds 8
python -B benchmarks/m214/run.py review $third
```

## 配对及数据解释

- [旧试验的配对顺序与手算](../m213/experiment.py)用于新构建。默认 26 个输入 × 两端 × 两种分区 × 两版 × 7 轮为 1,456 次独立 CLI 调用，每个组合的 6 个正式配对有三次基线先行和三次候选先行。允许指定至少一次预热和正偶数轮正式配对。每轮轮换用例与目标顺序。仅 Windows 正式时逐轮采样 CPU 忙碌比例，等待其低于 30% 才开始。一秒采样不能证明整轮均无干扰。
- 第一、二批沿用旧顺序。每例在一轮有四个位置，AB、BA、AB、BA 总是绑定对应位置，A 表示基线。第三批 `--balance-slots` 保留原有目标和分区的轮换，为相邻用例交错起始顺序。每过四轮，同一组合回到相同位置时，交换版本顺序。每八个正式轮次中，每种输入、目标、分区在四个位置各经历一次 AB 和一次 BA。该模式需要预热，正式轮次必须为 8 的倍数。在 `meta.json` 记录 `balanceSlots`，旧记录按原顺序复验。
- [进程计量](../m164/process_metrics.py)包含启动和排空两个管道，在进程外保存记录并检查证据。Windows 使用单进程峰值工作集，Linux 与 macOS 用独立辅助进程读取子进程峰值 RSS，Linux 可能包含执行前的内存底数。不要跨系统直接比较绝对值。
- `builds.json` 有主机和 MoonBit 工具链、moonrun 摘要与程序来源。`trial/meta.json` 有本次输入摘要和各项设置。`trial/inputs/` 保留原始规则与查询，`trial/samples.jsonl` 按实际调用顺序记录命令、预热标记、单次 ns、峰值字节、退出码及两路输出长度和 SHA-256。输出原件在 `trial/raw/<SHA256>`，相同字节只存一份。给定记录时，输入工作目录为 `trial/inputs/<name>`。发现版本或后端的输出差异时，先保存该次记录和实际字节再停止。无法启动或超时等进程错误另写 `trial/failure.json`。
- `trial/summary.json` 同时列出轮次负载、记录摘要、每个分区的覆盖、未知原因、首差及步数。诊断报告的 `evidence` 为空，不能当作判定完成。`trial/medians.csv` 每行是一种输入、目标和分区，列出两版用时及峰值的最小、中位、最大值。配对比先按同一轮计算候选除以基线，再取中位数。大于 1 表示候选开销更高，`HigherPairs` 为升高的配对数。全部退化均保留，不设固定耗时通过线。
- `review` 不执行任何 CLI，不改历史记录。它重建配对顺序和输入，校验归档中构建、逐次原始输出与退出码，独立复核诊断、预算和覆盖，再与原有 26 组参考摘要对照并重算两份汇总。重新核验时保留整个目录，冒烟模式只比三例。记录自洽无法证明外部来源，归档或交接时另保存清单及其独立摘要。

## 第七轮工具自检

2027-01-01 UTC，Windows x64、MoonBit RC3、Python 3.12.6。独立工作树以第六轮相同生产源码分别构建两套程序，源码模式和二进制模式各 48 次真实进程及只读复验通过。两次重复写入均被拒绝。在专用对照中只给第 2 次执行返回的 stdout 追加一个空格，工具保留两次原件并中止，没有生成成功汇总。[离线测试](test_run.py)另覆盖全部 26 个输入的摘要、默认配对顺序、归档损坏和分布计算。此处仅报告同源工具自检，正式数据另列。

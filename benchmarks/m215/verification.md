# M21.5 逐侧核对词法调用与 CLI 报告

从含第七轮提交 `7502020a718ad2aa67239d0321726203fa510e0e` 的本地 Git 工作树运行。需要 Python 3.10+、MoonBit、moonrun 和 Native 工具链。Windows 先按[首次运行](../../agent.md#第一次运行)启用 MSVC。两个输出路径都必须尚不存在。

```sh
python -B -m unittest discover -s benchmarks/m215 -p test_verify.py
python -B benchmarks/m215/verify.py _build/m215-smoke --smoke
python -B benchmarks/m215/verify.py _build/m215-proof
```

[验证脚本](verify.py)用 [Git 取源函数](../m212/stage.py)核对提交和按 LF 归一的 CLI 源码摘要 `494611ed980c059e8d1c192c8851b5a9b65e3241864c21e1ec42636120ebfdc6`。待测侧取当前工作树的生产文件，含尚未提交的修改。两版各在全新副本构建普通版和计数版，均为 Native 与 Wasm 发布程序。缺少历史对象、摘要不符、插桩位置不唯一均会失败。

- 冒烟包括 [12 组小样本](../m213/edges.py)和 [5 组预检与零预算对照](../m214/verify.py)，共 272 次。完整模式加上 [14 组千至万条规则](../m212/cases.py)，共 31 组 × 2 分区 × 2 后端 × 2 版本 × 2 构建方式 = 496 次。
- 每组按分区核对 8 次调用的退出码和原始 stdout，普通版 stderr 必须为空。沿用小样本与大负载的独立预期，控制组另查零步 UNKNOWN 或诊断归属及顺序。
- 计数版在左右两次策略适配前分别输出 `left`、`right`。基线进入 `lex_iptables`、当前版进入 `IptablesLexer::new` 时输出 `scan`。只允许预期的 stderr 标记序列，比较时允许 CRLF。每侧通过字节预检后须从两次变成一次，包括词法错误、相同输入和零预算。未通过的那侧始终为零次。

输出保留四份源码副本、八个程序、`builds.json` 的摘要、`inputs/` 的输入和 `raw/` 下每次调用的两条原始流。全部通过后，`results.json` 中的 `runs` 记录退出码、流摘要和逐侧调用次数，普通版的 `scans` 为 `null`。这里不采集性能数据。

[第八轮结果](../../docs/m215.md#计数与行为)对应[汇总](results.json)的 `verification`。`passedPreflightLeftRight` 两位按左、右排列，1 表示通过字节预检，0 表示拒绝。例如 `01` 表示左侧拒绝、右侧通过。

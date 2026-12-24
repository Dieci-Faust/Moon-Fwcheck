# Moon-Fwcheck v0.2.0 发布和验收

[GitHub 正式版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.2.0) · [源码与示例](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.2.0) · [Mooncakes 库](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)

v0.2.0 支持用同一批包[比较两版 `filter` 规则](m8a.md)，也能用命令行[验证一份策略](m8b.md)是否满足具体包和有限范围的要求。两项能力都只模拟单表。[多表追踪 `trace-path`](m8c.md) 仅在后续开发版源码中提供，v0.2.0 附件不包含此命令。

**已知限制**　`v0.2.0` 对垂直制表符、换页符和双引号内反斜线的处理与后续开发版有差异。在[三组复现输入](m8c-review.md#分词对照)中，正式版源码构建的 `trace` 报告 ACCEPT，含修复的开发版报告 DROP。遇到这类输入，请用包含 [`518ee12`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/518ee12acb0f5450b0ba99b2dfac22da41009463) 修复的源码复核。

**修复版与产物溯源**　历史附件保持不变。历史版与修复后的开发版都可能返回 `moon-fwcheck 0.2.0`。自动化请固定到已审阅、包含 `518ee12` 的完整源码 SHA。例如[四包工作流](../examples/github-actions/firewall-check.yml)使用 [`9731a86`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51549396555)。从当前工具检出构建并复核这一版可运行以下命令。

```sh
python3 scripts/build_release.py 9731a8636c3e66c76e550934977cbfff4c2704dd
python3 scripts/check_release_provenance.py _build/release/9731a8636c3e66c76e550934977cbfff4c2704dd --commit 9731a8636c3e66c76e550934977cbfff4c2704dd --version 0.2.0
```

对已有附件，只需把第二条命令的目录换成存放四个文件的目录。`--commit` 必填，从独立可信的发布记录或已审阅的源码取得。若把历史附件交给上面的命令，提交不符会退出 1。省略 SHA 或提供短 SHA 会退出 2。[校验脚本](../scripts/check_release_provenance.py)核对元数据、文件集合及随附清单中的三个摘要。它不能单独证明发布者身份或二进制确由该提交构建，请使用可信下载渠道。

## 选哪个文件

| 文件 | 用法 |
|---|---|
| [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/index.html) | 用支持 Worker 的现代浏览器打开。可断网使用，支持单表追踪和双版回放 |
| [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/main.wasm) | 安装 [MoonBit 工具链](https://www.moonbitlang.com/download/)，用 `moonrun` 执行 `analyze`、`trace`、`compare` 和 `verify` |
| [build.json](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/build.json) | 查看版本号、完整源码提交与工具链版本 |
| [SHA256SUMS](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/SHA256SUMS) | 核对以上三个附件的 SHA-256 |

将四个文件保存在同一目录，Linux 运行 `sha256sum -c SHA256SUMS`，macOS 运行 `shasum -a 256 -c SHA256SUMS`。PowerShell 运行 `Get-FileHash index.html,main.wasm,build.json -Algorithm SHA256`，按文件名逐项对照。确认 `build.json` 的 `version` 为 `0.2.0`，`commit` 对应 [v0.2.0 标签](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.2.0)。

[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)跟随通过检查的 `main` 更新。复现历史结果请保留当时的附件、规则文件与查询参数。[v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 对应 [a91052c](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a91052c93dd3eb0881a28e608c5b683d1f0d1899)，包含单表分析和追踪。升级时请注意[输入限制](../README.md#输入约定与限制)，新版 CLI 和工作台拒绝孤立 CR 及正文超过 10,238 个 UTF-8 字节的规则行。

## 一分钟验收

1. 打开 HTML，选择「Redis 规则顺序错误」，确认 TCP 6379 在第 6 行被放行。
2. 将第 6 行完整替换成 `-A INPUT -p tcp --dport 443 -j ACCEPT`，点「开始追踪」。预期第 7 行丢弃 6379。目的端口换为 443 后仍应放行。
3. 打开「双版对比」，选第 4 个包。两侧都应放行，左侧停在第 6 行，右侧停在第 8 行。点「首次不同」可定位到第 6 行。

命令行演示使用 [v0.2.0 源码压缩包](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.2.0.zip)里的 [examples](../examples/README.md) 目录。解压后将 `main.wasm` 放在与 `examples` 同级的目录内，在该目录执行以下命令。

```sh
moonrun main.wasm -- --version
moonrun main.wasm -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379 --format json
moonrun main.wasm -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
moonrun main.wasm -- verify examples/compare/after.v4 examples/verify/requirements.json
moonrun main.wasm -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
```

预期版本为 `moon-fwcheck 0.2.0`。追踪结果中 `traces[0].outcome.verdict` 为 `ACCEPT`，`traces[0].stopSpan.line` 为 `6`。比较结果有 2 个裁决变化、1 个路径变化和 1 个相同。修改后的规则满足 4 项具体包要求（`summary.satisfied = 4`），并证明了全部 3 项范围要求（`summary.proven = 3`）。

将两条 `verify` 命令中的规则文件换为 `examples/ai-order.v4`，都应退出 `4`。按[反例回放步骤](m8b.md#运行和回放)复核首个违反范围。只有结论为 `PROVEN` 时，才表示声明的完整范围满足该项要求。

## 从已发布模块验收

在调用方的 MoonBit 模块目录运行 `moon add Dieci-Faust/moon_fwcheck@0.2.0`，在 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`。新版沿用 v0.1.0 的[根包公开接口](../pkg.generated.mbti)，可继续使用[库调用示例](../README.md#库调用示例)。`compare` 与 `verify` 的命令行演示使用上方的 Wasm 附件。

在仓库根目录运行 `python3 scripts/check_package.py --version 0.2.0`。[脚本](../scripts/check_package.py)在独立临时项目安装指定版本，从发布包提取 README 库调用示例，编译 Wasm 并核对版本号和 SARIF 2.1.0 中的 `TRACE001`、`filter/INPUT`、TCP 443、第 3 行和 ACCEPT。首次运行要访问包索引。已有本地索引时可用 `--no-update` 跳过刷新。

## 从标签构建

在包含新版校验工具的干净 Git 副本根目录运行，保持当前分支。`v0.2.0` 标签中没有这两个溯源脚本。需要 Python 3.10+，Windows 可用 `py -3` 代替 `python3`。

```sh
git fetch origin tag v0.2.0
python3 scripts/test_release_provenance.py
python3 scripts/build_release.py v0.2.0
python3 scripts/check_release_provenance.py _build/release/v0.2.0 --commit 876c25f772bc0362fc7ca1a6282ee8e65fef3080 --version 0.2.0
```

这里的 SHA 只用于复现历史版。[构建脚本](../scripts/build_release.py)在临时副本里执行指定提交的 Git 归档中的构建代码，请只传入可信提交。它核对 Wasm 版本、SARIF 相对路径与行号、单包追踪、两版比较和修改前后的策略验证。历史 `v0.1.0` 仅有 `analyze` 和 `trace`，可用同一脚本重建。显式版本标签写入 `_build/release/<标签>/`，`HEAD` 或提交号写入 `_build/release/<完整 SHA>/`。不同文件不会被覆盖。跨编译器或平台重建时产物可能不同。脚本只在本地构建。

重建 `v0.1.0` 时，MoonBit RC3 会对三个字段全部私有的公开结构体发出 `pub_struct_all_private` 告警。仅当源码提交为 `a91052c93dd3eb0881a28e608c5b683d1f0d1899` 且编译器支持这条告警时，脚本才在临时根包中关闭该告警，并在 `build.json` 的 `rootPackageWarnings` 字段记录 `-pub_struct_all_private`。JS 和 Wasm 构建仍使用 `--deny-warn`。历史标签、归档中的 `.mbt` 源码和已发布附件保持原样。

在同一根目录继续运行下面的命令，用历史版本自己的测试验收源码和 HTML。第一条命令只需执行一次，目标目录应尚不存在。浏览器测试需要 Node.js、Playwright 和 Chrome，详见[工作台说明](../web/README.md#验证)。

```sh
git worktree add --detach ../Moon-Fwcheck-v020 v0.2.0
python3 ../Moon-Fwcheck-v020/scripts/check_source.py
python3 ../Moon-Fwcheck-v020/scripts/check_examples.py --release
python3 ../Moon-Fwcheck-v020/scripts/check_m8a.py --release
python3 ../Moon-Fwcheck-v020/scripts/check_m8b.py --release
node ../Moon-Fwcheck-v020/scripts/test_web.cjs _build/release/v0.2.0/index.html
```

## Pages 部署边界

[三平台检查](../.github/workflows/stable_check.yml)会在 Linux 上额外验证浏览器交互、断网副本和子路径加载。只把通过测试的 `index.html` 复制到独立上传目录。工作区里的其他文件、浏览器导入的策略和本地测试产物不会进入站点。

主分支推送或手动运行主分支检查时，三个平台全部通过后才调用 [Pages 部署](../.github/workflows/pages.yml)。只有部署任务有站点写入和身份令牌权限。拉取请求运行测试，不发布站点。

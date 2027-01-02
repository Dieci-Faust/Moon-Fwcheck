# Moon-Fwcheck v0.5.0 发布和验收

[GitHub v0.5.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.5.0) · [源码与示例](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.5.0.zip) · [Mooncakes](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.5.0) · [从 0.3.0 升级](m19.md#兼容性)

- **离线网页**　打开 [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.5.0/index.html)，点[审核我的变更](../web/README.md#比较自己的规则)或「先看 SSH 示例」。在 SSH 示例中，四个样本路径不变，范围比较确认 255 个来源失去放行。未知表示证据不足。
- **命令行**　[main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.5.0/main.wasm) 用 `moonrun main.wasm -- --version` 核对版本，再用同版源码中的输入运行[范围比较](usage.md#比较指定范围内的最终裁决)。可指定固定连接状态。
- **MoonBit**　在调用方执行 `moon add Dieci-Faust/moon_fwcheck@0.5.0`。[根包旧调用](../README.md#库调用示例)保留。[范围子包](m12.md#独立调用)接受强类型查询和原始字节。完整解构旧 `Packet` 的代码需检查警告 0056。
- **核对来源**　将网页、命令行、[build.json](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.5.0/build.json) 与 [SHA256SUMS](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.5.0/SHA256SUMS) 存在同一目录。核对三个文件的 SHA-256，确认构建记录的版本与标签指向的提交。跨平台复建的网页字节可能不同。

在完整 Git 副本中获取标签和对应源码，使用 MoonBit 工具链、Python 3.10+ 和 Node.js。将末行的 RELEASE_SHA 换成第一行输出的完整提交号。只校验下载件时，单独存放四个附件，跳过安装与构建，将末行目录换成下载目录。

```sh
git rev-parse "v0.5.0^{commit}"
python -B scripts/check_package.py --version 0.5.0 --range
python -B scripts/build_release.py v0.5.0
python -B scripts/check_release_provenance.py _build/release/v0.5.0 --commit RELEASE_SHA --version 0.5.0
```

**发行验收结果。** [700dadb](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/700dadb76e188c0504072afac06d4c74605f14c5) 通过[三平台与 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53281108473)。从 Mooncakes 安装的 596 个文件与发行 ZIP 逐字节一致。Wasm 和 JS 均复现 TCP 443 第 3 行放行和 SSH 收回数 255、128、0。四个公开附件下载后逐字节相符。下游版本及安装证据见[配套版本实装](ecosystem.md#配套版本实装)。

## 历史版本 v0.3.0

以下命令、附件和验收结果仅对应 v0.3.0。另见 [v0.4.0 预发布验收](pre040.md)。

[GitHub 正式版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) · [源码与示例](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0) · [Mooncakes 库](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) · [与 v0.2.0 的差异](https://github.com/Dieci-Faust/Moon-Fwcheck/compare/v0.2.0...v0.3.0)

`v0.3.0` 在命令行新增 [`trace-path`](m8c.md)，可以沿给定路由追踪一个入站首包的目的改写和过滤结果。工作台增加[双版诊断提示](../web/README.md#验收双版诊断)。根包导入路径和公开接口保持兼容。

**升级时先回放旧策略。** [分词修复](m8c-review.md#分词对照)涉及垂直制表符、换页符和双引号内的反斜线。在三组复现输入上，`v0.2.0` 的 `trace` 返回 ACCEPT，修复后返回 DROP。老版本的附件与标签保持原样。[旧版验收说明](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/a1088692b30696b4b4f43965dbf7e41dccdf80bf/docs/release.md)记录了区分同版本号开发构建的方法。

源码还包含 [M9 手动接入模板](m9.md)、[M10.1 离线演练](m10.md)和[学习笔记](security-learning-notes.md)。门禁示例继续固定其独立验收过的工具提交和 Wasm 摘要。M10.1 未使用独立留出集或内核观测，不能据此报告实际准确率。

### 选哪个文件

| 文件 | 用法 |
|---|---|
| [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/index.html) | 用支持 Worker 的现代浏览器打开。可断网使用，支持单表追踪和双版回放 |
| [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/main.wasm) | 安装 [MoonBit 工具链](https://www.moonbitlang.com/download/)，用 `moonrun` 执行 `analyze`、`trace`、`compare`、`verify` 和 `trace-path` |
| [build.json](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/build.json) | 查看版本号、完整源码提交与工具链版本 |
| [SHA256SUMS](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/SHA256SUMS) | 核对以上三个附件的 SHA-256 |

将四个文件保存在同一目录，Linux 运行 `sha256sum -c SHA256SUMS`，macOS 运行 `shasum -a 256 -c SHA256SUMS`。PowerShell 运行 `Get-FileHash index.html,main.wasm,build.json -Algorithm SHA256`，按文件名逐项对照。确认 `build.json` 的 `version` 为 `0.3.0`，`commit` 对应 [v0.3.0 标签](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0)。

[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)跟随通过检查的 `main` 更新。复现历史结果请保留当时的附件、规则文件与查询参数。[v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 对应 [a91052c](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a91052c93dd3eb0881a28e608c5b683d1f0d1899)，包含单表分析和追踪。升级时请注意[输入限制](usage.md#输入约定与限制)，新版 CLI 和工作台拒绝孤立 CR 及正文超过 10,238 个 UTF-8 字节的规则行。

### 一分钟验收

1. 打开 HTML，选择「Redis 规则顺序错误」，确认 TCP 6379 在第 6 行被放行。
2. 将第 6 行完整替换成 `-A INPUT -p tcp --dport 443 -j ACCEPT`，点「开始追踪」。预期第 7 行丢弃 6379。目的端口换为 443 后仍应放行。
3. 打开「双版对比」，选第 4 个包。两侧都应放行，左侧停在第 6 行，右侧停在第 8 行。点「首次不同」可定位到第 6 行。

命令行演示使用 [v0.3.0 源码压缩包](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.3.0.zip)里的 [examples](../examples/README.md) 目录。解压后将 `main.wasm` 放在与 `examples` 同级的目录内，在该目录执行以下命令。

```sh
moonrun main.wasm -- --version
moonrun main.wasm -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379 --format json
moonrun main.wasm -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
moonrun main.wasm -- verify examples/compare/after.v4 examples/verify/requirements.json
moonrun main.wasm -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
moonrun main.wasm -- trace-path examples/path/ingress.v4 examples/path/local.json
moonrun main.wasm -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

预期版本为 `moon-fwcheck 0.3.0`。追踪结果中 `traces[0].outcome.verdict` 为 `ACCEPT`，`traces[0].stopSpan.line` 为 `6`。比较结果有 2 个裁决变化、1 个路径变化和 1 个相同。修改后的规则满足 4 项具体包要求（`summary.satisfied = 4`），并证明了全部 3 项范围要求（`summary.proven = 3`）。

两条 `trace-path` 都应返回 `ACCEPT`。本机包用 3 步到达第 8 行 INPUT。转发包在第 3 行改写目的为 `198.51.100.20:8080`，第 2 步在第 9 行 FORWARD 放行。工作台与根包不提供该命令。

将两条 `verify` 命令中的规则文件换为 `examples/ai-order.v4`，都应退出 `4`。按[反例回放步骤](m8b.md#运行和回放)复核首个违反范围。只有结论为 `PROVEN` 时，才表示声明的完整范围满足该项要求。

### 从已发布模块验收

在调用方的 MoonBit 模块目录运行 `moon add Dieci-Faust/moon_fwcheck@0.3.0`，在 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`。新版沿用 v0.1.0 的[根包公开接口](../pkg.generated.mbti)，可继续使用[库调用示例](../README.md#库调用示例)。`compare`、`verify` 与 `trace-path` 的命令行演示使用上方的 Wasm 附件。

在仓库根目录运行 `python3 scripts/check_package.py --version 0.3.0`。[脚本](../scripts/check_package.py)在独立临时项目安装指定版本，从发布包提取 README 库调用示例，编译 Wasm 并核对版本号和 SARIF 2.1.0 中的 `TRACE001`、`filter/INPUT`、TCP 443、第 3 行和 ACCEPT。首次运行要访问包索引。已有本地索引时可用 `--no-update` 跳过刷新。

### 从标签构建

在 Git 副本中使用 Python 3.10+ 和 MoonBit 工具链。从 [GitHub 发布记录](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0)取得完整提交号，核对下面第一组命令的输出。带注解的标签需要解析为提交。

```sh
git fetch origin tag v0.3.0
git rev-parse "v0.3.0^{commit}"
```

确认与发布记录一致后，在仓库根目录运行以下命令。将 `RELEASE_SHA` 换成已核实的 40 位提交号。若只验证下载的四件附件，可直接运行最后一条，将目录换成下载目录。

```sh
python3 scripts/test_release_provenance.py
python3 scripts/build_release.py v0.3.0
python3 scripts/check_release_provenance.py _build/release/v0.3.0 --commit RELEASE_SHA --version 0.3.0
```

[校验脚本](../scripts/check_release_provenance.py)检查附件集合、版本、提交号及三个文件的摘要。仅靠附件之间的一致性无法验证发布者身份，请使用可信下载渠道。[构建脚本](../scripts/build_release.py)在临时副本执行指定 Git 归档中的代码，只应传入可信版本。它核对版本、SARIF 位置、单包追踪、双版比较和策略验证，从 `v0.3.0` 起还复测范围证明及两条入站路径。指定版本标签会写入 `_build/release/<标签>/`，指定提交或 `HEAD` 会按完整 SHA 分目录。已有的不同文件不会被覆盖。跨平台、跨工具链重建的字节可能不同。

**含 M19 的源码。** 构建时还会用暂存的 `main.wasm` 运行同一归档内的 [UFW 三状态检查](m19.md#复现-ufw-样例)，核对两种分区、普通与紧凑报告、预算、缺状态和两侧文件回放。文件回放按字段与类型核对来源、空诊断列表和整条轨迹，拒绝重复 JSON 字段。自 `0.3.8` 起必须具备这些样例和检查。历史标签 `v0.3.7` 不含 M19，随后支持 M19 的开发构建也曾显示 `0.3.7`。复验时先按可信提交核对四件附件，再从对应源码根目录将[示例命令](m19.md#回放差异)中的 `moon run cmd/main --` 换成 `moonrun /path/to/main.wasm --`。规则参数保留 `examples/compare/` 开头的正斜杠相对路径，确保报告中的来源一致。

重建 `v0.1.0` 时，MoonBit RC3 会对三个字段全部私有的公开结构体发出 `pub_struct_all_private` 告警。仅当源码提交为 `a91052c93dd3eb0881a28e608c5b683d1f0d1899` 且编译器支持这条告警时，脚本才在临时根包中关闭该告警，并在 `build.json` 的 `rootPackageWarnings` 字段记录 `-pub_struct_all_private`。JS 和 Wasm 构建仍使用 `--deny-warn`。历史标签、归档中的 `.mbt` 源码和已发布附件保持原样。

在同一根目录继续运行下面的命令，用标签中的测试验收源码和 HTML。第一条命令只需执行一次，目标目录应尚不存在。浏览器测试需要 Node.js、Playwright 和 Chrome，详见[工作台说明](../web/README.md#验证)。

```sh
git worktree add --detach ../Moon-Fwcheck-v030 v0.3.0
python3 ../Moon-Fwcheck-v030/scripts/check_source.py
python3 ../Moon-Fwcheck-v030/scripts/check_examples.py --release
python3 ../Moon-Fwcheck-v030/scripts/check_m8a.py --release
python3 ../Moon-Fwcheck-v030/scripts/check_m8b.py --release
python3 ../Moon-Fwcheck-v030/scripts/check_m8c.py --release
node ../Moon-Fwcheck-v030/scripts/test_web.cjs _build/release/v0.3.0/index.html
```

## Pages 部署边界

[三平台检查](../.github/workflows/stable_check.yml)会在 Linux 上额外验证浏览器交互、断网副本和子路径加载。只把通过测试的 `index.html` 复制到独立上传目录。工作区里的其他文件、浏览器导入的策略和本地测试产物不会进入站点。

主分支推送或手动运行主分支检查时，三个平台全部通过后才调用 [Pages 部署](../.github/workflows/pages.yml)。只有部署任务有站点写入和身份令牌权限。拉取请求运行测试，不发布站点。

# Moon-Fwcheck 发布和验收

[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)跟随通过检查的 `main`。需要复现某一版结果时，请下载 [v0.1.0 的固定附件](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0)。

## 选哪个文件

| 文件 | 用法 |
|---|---|
| [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/index.html) | 保存到本地，用支持 Worker 的现代浏览器打开。可以直接断网使用 |
| [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/main.wasm) | 安装 [MoonBit 工具链](https://www.moonbitlang.com/download/)，用 `moonrun main.wasm -- --help` 检查命令入口 |
| [build.json](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/build.json) | 查看源码提交和编译器版本 |
| [SHA256SUMS](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/SHA256SUMS) | 在四个文件的同一目录运行 `sha256sum -c SHA256SUMS`。PowerShell 可用 `Get-FileHash index.html,main.wasm,build.json -Algorithm SHA256` 逐项对照 |

发布标签 [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.1.0) 指向 [a91052c](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a91052c93dd3eb0881a28e608c5b683d1f0d1899)。该提交包含 M1–M6、工作台修复和 M7 已实现的剪枝优化。优化前性能对照仍使用 `d73a0ac`。标签之后补充的验收脚本和部署工作流在主分支维护。

## 一分钟验收

1. 打开 HTML，选择「Redis 规则顺序错误」，点追踪区的第 6 行，确认 TCP 6379 在这里被放行。
2. 将第 6 行完整替换成 `-A INPUT -p tcp --dport 443 -j ACCEPT`，点「开始追踪」。预期第 7 行丢弃 6379。目的端口换为 443 后仍应放行。
3. 下载 JSON，核对 `traces[0].outcome.verdict` 和 `stopSpan.line`。命令执行成功和数据包被放行是两回事。更多样例见[场景回放](../examples/README.md)。

命令行演示可以下载[同版本示例](https://raw.githubusercontent.com/Dieci-Faust/Moon-Fwcheck/v0.1.0/examples/ai-order.v4)，将它和 `main.wasm` 放在同一目录执行。

```sh
moonrun main.wasm -- analyze ai-order.v4
moonrun main.wasm -- trace ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
```

## 从已发布模块验收

在主分支根目录运行 `python3 scripts/check_package.py --version 0.1.0`。脚本在独立临时项目安装 [Mooncakes 模块](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)，从发布包提取 README 库调用示例，编译 Wasm 并检查 SARIF 2.1.0 中的 `TRACE001`、`filter/INPUT`、TCP 443、第 3 行和 ACCEPT。首次运行要访问包索引。已有本地索引时可用 `--no-update` 跳过刷新。

## 从标签构建

使用含发布脚本的主分支，保留本地 Git 标签。在仓库根目录运行以下命令。Windows 可用 `py -3` 代替 `python3`。

```sh
git fetch origin tag v0.1.0
python3 scripts/build_release.py v0.1.0
node scripts/test_web.cjs _build/release/v0.1.0/index.html
python3 scripts/check_examples.py --release
```

[构建脚本](../scripts/build_release.py)使用指定提交的 Git 归档，在临时副本里执行该版本的构建脚本。因此只应传入可信提交。它会用 Redis 示例检查 Wasm 裁决，再将四个文件写到 `_build/release/v0.1.0/`。若目标目录已有内容且摘要不同，脚本停止，避免覆盖原产物。构建不会自动发版。跨编译器或平台重建时，不能假设二进制逐字节相同。

浏览器验收需要 Node.js 和 Playwright。可通过 `CHROME_PATH` 选择本机 Chrome，详见[工作台说明](../web/README.md#验证)。所有示例仅供离线分析。

## Pages 部署边界

[三平台检查](../.github/workflows/stable_check.yml)会在 Linux 上额外验证浏览器交互、断网副本和子路径加载。只把通过测试的 `index.html` 复制到独立上传目录。工作区里的其他文件、浏览器导入的策略和本地测试产物不会进入站点。

主分支推送或手动运行主分支检查时，三个平台全部通过后才调用 [Pages 部署](../.github/workflows/pages.yml)。只有部署任务有站点写入和身份令牌权限。拉取请求运行测试，不发布站点。

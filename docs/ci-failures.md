# CI 失败日志

按日期倒序记录。每次写明提交、失败步骤、影响、排查依据和修复验证。月赛交付前按 [agent.md](../agent.md) 核对最终提交。

## 2026-12-24 · Linux 重建 v0.1.0 时遇到新增告警

`61921df1c4f8bf9bb128dee2abae23ce7a5eeb18` 的[运行 #63](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51554401309)中，Windows 和 macOS 通过。[Linux](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51554401309/job/159333953795) 的 `Smoke-test local release build and release provenance` 步骤退出 1，Pages 跳过部署。

**定位**　公开任务记录只显示了失败步骤和退出码。在 WSL 干净副本用 `moonc v1.0.0-rc3+59b6157b9` 顺序执行同一步骤，溯源负例通过，`python3 scripts/build_release.py v0.1.0` 在旧版 JS 构建中失败。`PortSet`、`Ipv4Trie`、`Ipv6Trie` 触发新增告警 102（`pub_struct_all_private`），`--deny-warn` 将其视作错误。相同源码在 RC2 通过。

**修复**　[`07b66a3`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/07b66a3157dffa0846fffe62a52414cedf08b580) 仅在原 `v0.1.0` 的完整 SHA 匹配且编译器识别该告警时，为临时根包追加一项告警设置，并写入 `build.json`。保留 JS 和 Wasm 的 `--deny-warn` 以及三次发布构建。详见[重建说明](release.md#从标签构建)。

**复验**　从修复提交的干净副本运行[溯源与告警范围测试](../scripts/test_release_provenance.py)。Windows RC1、WSL RC2 和 RC3 均通过测试及 `v0.1.0` 重建。WSL RC3 连续构建 `v0.1.0`、`v0.2.0` 与 `HEAD`，三份产物均按完整提交号和版本复核通过。仅 RC3 重建 `v0.1.0` 时记录了 `rootPackageWarnings`。最终推送的四项检查按提交号在交付回复中列出。

## 2026-12-21 · Linux 浏览器输入超时（已修复）

提交 `af35586` 的 `check` 运行编号为 `50744094679`，原运行已删除。Windows 和 macOS 通过，Linux 在离线工作台验收时失败，Pages 跳过部署。

**定位**　[浏览器测试](../scripts/test_web.cjs)用 Playwright 向 `#rules` 填入 2,001 行，验证工作台能拒绝超出 2,000 行上限的输入。`page.fill` 超过默认的 6 秒，测试尚未点击“分析”。Windows 本机实测约 3 秒，模拟 Chromium CPU 降速 3 倍时约 13.2 秒。

**修复**　[`e1badcd`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/e1badcdf45847ab8e159fefd7bd02752005f1fc8) 仅将这一次输入操作的等待上限调至 20 秒，其他测试操作仍默认 6 秒，工作台计算上限仍为 10 秒。补充断言，检查超限时切换到纯文本并显示行数限制，修正规则后恢复语法高亮。

**验证**　常速和模拟降速均通过。修正输入后，追踪显示第 121 步的 `DROP` 裁决。[修复提交的三平台检查和 Pages 部署全部通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50787276937)。复跑步骤见[工作台验证说明](../web/README.md#验证)。

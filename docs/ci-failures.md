# CI 失败日志

按日期倒序记录。每次写明提交、失败步骤、影响、排查依据和修复验证。月赛交付前按 [agent.md](../agent.md) 核对最终提交。

## 2027-01-02 · Playgrounds 三个包在 Git 检出中缺少接口

[0319829 的运行 #46](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53282967318) 中，policy、minimal-consumer 和 vscode 在三平台打包时共九项失败，接收复核跳过。Windows 本地 Git 克隆复现。尽管 `moon info` 已生成八份接口，仓库忽略规则仍让打包程序排除了它们。没有 Git 元数据的源码副本不受该规则影响，所以此前的本地验收未能发现问题。

[77f13c4](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/77f13c496d1deb22704f5896ce41583cb8acb4dd) 只为三包的八个路径设置例外并纳入跟踪。验包清单没有放宽。Windows 从新克隆和提交归档分别打包，三份 ZIP 各自逐字节相同，依次含 29、39、37 个文件。[运行 #47](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53283557240) 23 项全绿后才上传正式包。

## 2027-01-02 · Playgrounds 新增规则未登记

配套仓 [8d9a3f9 的运行 #44](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53240304394)中，三个平台的 minimal-consumer 在 `Check whole-family exclusions with synthetic metadata` 失败，后续工件复验跳过。新增两份 P23 规则改变了公开路径清单。用固定 M10 文件和合成元数据在本机复现，未接触独立样本。

[4ba172b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/4ba172b5741f13449956902fb6688811342d4189) 保留旧清单，登记两份文件及 33 份内联、生成和拒绝测试用到的规则，更新指纹并补测改名副本。本机 28 项筛选测试通过，Wasm 和 JS 各复核 20 份 P23 报告。三平台筛选及工件复验见[运行 #45](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53241064891)。完整 P23 审核仍由本机执行。

## 2026-12-24 · M9 独立接入仓库的预期阻断

外审修正后，私有演示仓库可信提交 `9fbb8a4` 使用固定 RC3 和相同候选重跑。[运行 51582822546](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51582822546) 仅 `Verify packets and ranges` 步骤按预期失败。两批退出 `0/4`，门禁 `blocked/1`，上传成功。下载并核对工件摘要后重放，反例追踪完整一致。[运行 51583033479](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51583033479) 验证修复版，退出 `0/0`，门禁 `passed/0`。两次使用同一份受审要求及相同的 Wasm。

私有演示仓库的候选 `20ca7a8` 收窄了 SSH 来源，并把自身副本的要求改为 DROP。运行 `51574329569` 在 `Verify packets and ranges` 步骤按预期失败，两批分别退出 0 和 4。上传成功，下载的范围反例重放至第 3 行默认 DROP。恢复示例的候选 `8c7dcf2` 在同一工作流与要求下通过运行 `51574510606`。这组负例独立于主仓月赛检查，详见[完整提交与验收结果](m9.md#托管验收记录)。

## 2026-12-24 · 旧标签重建复验通过

原运行编号 `51554401309` 已删除。[`07b66a3`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/07b66a3157dffa0846fffe62a52414cedf08b580) 处理了 MoonBit RC3 重建 `v0.1.0` 时新增的 `pub_struct_all_private` 告警，详见[适用范围与复现步骤](release.md#从标签构建)。[`5a34eb8` 的运行 #64](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51556081029) 已通过三平台检查及 Pages 部署。

## 2026-12-21 · Linux 浏览器输入超时（已修复）

提交 `af35586` 的 `check` 运行编号为 `50744094679`，原运行已删除。Windows 和 macOS 通过，Linux 在离线工作台验收时失败，Pages 跳过部署。

**定位**　[浏览器测试](../scripts/test_web.cjs)用 Playwright 向 `#rules` 填入 2,001 行，验证工作台能拒绝超出 2,000 行上限的输入。`page.fill` 超过默认的 6 秒，测试尚未点击“分析”。Windows 本机实测约 3 秒，模拟 Chromium CPU 降速 3 倍时约 13.2 秒。

**修复**　[`e1badcd`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/e1badcdf45847ab8e159fefd7bd02752005f1fc8) 仅将这一次输入操作的等待上限调至 20 秒，其他测试操作仍默认 6 秒，工作台计算上限仍为 10 秒。补充断言，检查超限时切换到纯文本并显示行数限制，修正规则后恢复语法高亮。

**验证**　常速和模拟降速均通过。修正输入后，追踪显示第 121 步的 `DROP` 裁决。[修复提交的三平台检查和 Pages 部署全部通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50787276937)。复跑步骤见[工作台验证说明](../web/README.md#验证)。

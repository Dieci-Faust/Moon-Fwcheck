# Linux 测试机

## 只复核本地归档

第四轮复审后，只有原压缩包与校验文件的便携目录也可重复接收完全相同的数据，不自动补写展开件。硬链接、部分展开、冲突或多余文件均拒绝。核对 Docker 和 Compose 版本格式，M10 检查完整进度记录与回复包长度。既有八份证据的固定摘要不变。

在主仓根目录用 Python 3.12+ 运行。以下命令不需要 SSH、Docker 或发包权限，也不会重写原件。公开检出可运行单测，具备主仓本地 Git 历史时还可单独复核 WSL2。

```powershell
python -B -m unittest discover -s scripts/linux_lab
python -IB scripts/linux_lab/client.py review wsl
python -IB scripts/linux_lab/client.py review 20270101T062728Z-fwcheck-b3908d28
python -IB scripts/linux_lab/client.py review m10
python -IB scripts/linux_lab/client.py review all
```

- `review <ID>` 和 `fetch <ID>` 使用同一套[归档检查](evidence.py)与复核。默认读 `_build/linux-lab/<ID>/result.tar.gz` 和同目录 `SHA256SUMS`。复制到别处时保留 ID 目录名，用 `--root <八个目录的父目录>`。若携带展开件，必须齐全并与归档逐字节相同。拒绝链接、越界、重复成员、额外流或文件、错误 ID、任务、状态和清单。单个成员和压缩包各限 8 MiB，解压总量限 32 MiB。
- `m10` 取[两批指定任务](pinned.py)与仓内 WSL2 原件做[逐 ID 对照](m10.py)。`all` 还查另外六份包。不会用同名任务的其他记录补缺。汇总时逐项报告 `UNVERIFIED`，缺失或失败返回非零。没有本地测试机归档时，单测通过仍不能算八份包已验。
- Git 只需本地已有相应任务的提交。源码副本可加 `--projects ..` 指向含各仓的父目录。Docker 只复核已知版本的自检及清理日志，无需任何 Git 历史。当前工作树中的脚本缺失或不符会提示 `WORKTREE DIFF`，仍使用经核对的 Git 文件。固定提交缺失、导出脚本或输入摘要不符均停止。不会从归档执行脚本，也不在线补取依赖。

| 任务 | 本地 Git 目录与固定版本 | 复核范围 |
|---|---|---|
| fwcheck | `Moon-Fwcheck` · `edc4929a51e2c5f88b28d604b37c9fb2abff3743` | 同版探针、计数表解析器、输入和核验器。WSL2 缺少三次读表的退出状态，只有[已固定摘要的旧件](../../docs/m10-pilot.md#六轮离线对照)例外 |
| playgrounds | `Moon-Fwcheck-playgrounds` · `0d9341fd2029d4b822ca149dc87d8d41e8e94869` | 从该提交另取消费端 `moon.mod`、`cases/moon.pkg`、`cases/main.mbt` 并核对摘要。需要 MoonBit、Node.js 和本机 Mooncakes 的 `Dieci-Faust/moon_fwcheck@0.3.0` 源码缓存 |
| nftcheck | `Moon-Ntwcheck` · `93f2d96a88e1390951c3a6df82bae71cd0a964b3` | 只在临时副本使用 `check_linux.py` 的 `cases` 与 `classify`，不调用系统网络工具 |

Playgrounds 从 `$MOON_HOME/cache/deps/v1/sources/Dieci-Faust/moon_fwcheck/0.3.0` 读取根包与 `internal/terminal` 的 33 份编译输入，默认 `MOON_HOME` 为 `~/.moon`。逐文件统一 LF 后，用路径到 SHA-256 的字典按键排序，按 Python `json.dumps(..., sort_keys=True)` 的默认空白计算总摘要。只有匹配 [LIBRARY](pinned.py) 才在临时目录放入依赖，检查来源及版本后用 `--frozen` 回放。旧版缓存布局或缺依赖需先在仓外准备好相同缓存。

两批的安装清单仅 `lab.py` 摘要不同。第一批清单为 `77cc81116118d91754b4033ac238b7d8ad36599de187ca3119260c7fae37064b`，第二批为 `a8dc628b9edeaaff3ec9b7bbc56300a9f29154126ffc5a94dca045e9dd0f115f`。版本由本地允许列表确定。八个历史 ID 还逐一绑定原始压缩包 SHA-256，即使一起改写同目录校验文件也无法替换。对其他 ID，校验文件只能确认传输一致性，无法证明来源。复验不重新部署历史运行器。见[第四轮验收](../../docs/VERIFICATION.md#第四轮离线复验)。

## 运行和取回

以下为另行安排的远端操作。`home` 是已核对主机密钥的本地 SSH 别名。服务端入口是普通用户家目录下的 `~/moon-lab/lab`。无需 sudo，不开监听端口。

```powershell
ssh home '~/moon-lab/lab status'
ssh home '~/moon-lab/lab start all'
ssh home '~/moon-lab/lab status'
```

`start all` 返回四个任务 ID。也可以把 `all` 换为表中的单个任务。每次执行都会新建一份记录。只想查看时运行 `status`，不要重复提交。

| 任务 | 在 Linux 执行 | 取回后的复核 |
|---|---|---|
| `fwcheck` | [M10.2](../../docs/m10-pilot.md) 普通账户独立回环环境，每轮 8 个校准和 240 个样本，重建两轮 | 在临时目录使用本地固定版本的核验器，检查三次读表、命中计数、裁决、终止行、跨轮一致性与负例 |
| `playgrounds` | 公开案例采集。独立的发送端和路由命名空间，只用虚拟接口 | 在固定源码副本用已发布的 0.3.0 库回放 Wasm 与 JS，核对 28 个可比查询和 5 个对照，排除 8 个不可比查询 |
| `nftcheck` | M2.4 在隔离环境用 nft 和 iptables-restore 执行 28 项输入检查 | 核对输入摘要、退出码对应的诊断分类和预期结果。没有逐包裁决 |
| `docker` | 用本机静态 BusyBox 导入临时镜像。容器禁用外部网络，只读、非 root、无挂载和额外能力，仅有回环。检查后清除此任务的容器及镜像 | 核对运行和清理成功记录。仅验证 Netpol 后续可用的容器环境，没有集群或 CNI 测试 |

用返回的 ID 替换下面的 `<ID>`。前两行分别查看状态和日志。等状态为 `passed` 或 `failed` 后再取回。

```powershell
ssh home '~/moon-lab/lab status <ID>'
ssh home '~/moon-lab/lab log <ID>'
python -IB scripts/linux_lab/client.py home fetch <ID>
```

- 每次启动一个独立 tmux 会话，使用专用 socket。四类任务共用一把文件锁，同一时刻只执行一个。SSH 断开后可重连查看，系统重启或会话被终止后不自动续跑。显示 `interrupted` 时保留原目录，再提交新任务。
- `status` 默认显示最近 20 项，传入 ID 可以看更早的记录。时间为 UTC。`queued` 代表等待锁，`running` 代表已开始。任务降低调度优先级，每个探针或复核命令最长 900 秒。开始前剩余磁盘空间需至少 1 GiB。
- 远端原始目录为 `~/moon-lab/runs/<ID>/`。客户端检查包摘要、任务 ID、任务类型、文件清单及成功包的探针摘要，写入本地 `_build/linux-lab/<ID>/`。SHA-256 用于检查传输一致性。主仓原有 WSL2 归档不变。重复取回相同内容会重做复核，遇到本地差异则保留原件并停止。
- 远端 `passed` 只表示该端采集及内置检查成功。还需确认本地 `fetch` 退出 0。失败包会保存日志和可用的部分记录，并返回失败。`archive-failed` 或 `launch-failed` 时检查原目录。没有自动清理旧证据或版本的计划任务。

## 安装或更新

已安装的测试机日常无需重复部署。首次部署需要本地 Python 3.12、Git、OpenSSH 和三个仓库的对应提交。主仓同级目录分别为 `Moon-Fwcheck-playgrounds` 和 `Moon-Ntwcheck`。Playgrounds 本地复核还需要前述工具和依赖缓存。远端不需要 MoonBit。

```powershell
python -B -m unittest discover -s scripts/linux_lab
python -IB scripts/linux_lab/client.py home install
ssh home '~/moon-lab/lab status'
```

- 服务端使用 Linux、Python 3.12+、tmux、GNU timeout、iproute2、unshare、iptables/ip6tables 的 nf_tables 后端和 nft。要求普通用户可以创建独立用户和网络命名空间。隔离失败就停止，无宿主规则回退。Docker 自检额外要求可访问本机系统 Docker、Compose 和静态 `/usr/bin/busybox`。
- [固定来源](pinned.py)中的 `SOURCES` 列出三仓提交及文件清单。完整安装才需要三仓同时在场。更换版本前核对样本、隔离条件和脚本，保留旧版来源及摘要映射，经复审再更新允许的安装清单。未提交的业务代码不随包上传。
- [安装器](install.py)先检查目录和摘要，再将入口原子切换到 `~/moon-lab/releases/<清单 SHA-256>/lab.py`。已提交的任务仍使用原版。重复安装同一版本会重新核对文件。目录仅当前账户可访问。没有修改 AppArmor、sudo、Docker 服务、开机启动或 SSH 配置。
- [运行器](lab.py)只接受表中的固定任务，不接收外部命令、目标地址或自定义规则。命名空间仍共享宿主内核。宿主 Docker 套接字权限很高，只在可信账户下运行已审阅的[容器自检](docker_smoke.py)。M9 三例、独立留出集、生产网络与真实集群都不在本批范围。

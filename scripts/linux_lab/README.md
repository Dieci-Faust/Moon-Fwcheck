# Linux 测试机

在主仓根目录使用 PowerShell。命令中的 `home` 是本地 SSH 别名，可换成已配置并核对过主机密钥的测试机。服务端入口是普通用户家目录下的 `~/moon-lab/lab`。无需 sudo，不开监听端口。

## 运行和取回

```powershell
ssh home '~/moon-lab/lab status'
ssh home '~/moon-lab/lab start all'
ssh home '~/moon-lab/lab status'
```

`start all` 返回四个任务 ID。也可以把 `all` 换为表中的单个任务。每次执行都会新建一份记录。只想查看时运行 `status`，不要重复提交。

| 任务 | 在 Linux 执行 | 取回后的复核 |
|---|---|---|
| `fwcheck` | [M10.2](../../docs/m10-pilot.md) 普通账户独立回环环境，每轮 8 个校准和 240 个样本，重建两轮 | 在临时目录使用本地固定版本的核验器，检查三次读表、命中计数、裁决、终止行、跨轮一致性与负例 |
| `playgrounds` | 公开案例采集。独立的发送端和路由命名空间，只用虚拟接口 | 在配套仓用已发布的 0.3.0 库回放 Wasm 与 JS，核对 28 个可比查询和 5 个对照，排除 8 个不可比查询 |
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

已安装的测试机日常无需重复部署。首次部署需要本地 Python 3.12、Git、OpenSSH 和三个仓库的对应提交。主仓同级目录分别为 `Moon-Fwcheck-playgrounds` 和 `Moon-Ntwcheck`。Playgrounds 本地复核还需要 MoonBit、Node.js 和已准备好依赖的 `bridges/minimal-consumer`。远端不需要 MoonBit。

```powershell
python -B scripts/linux_lab/test_client.py
python -IB scripts/linux_lab/client.py home install
ssh home '~/moon-lab/lab status'
```

- 服务端使用 Linux、Python 3.12+、tmux、GNU timeout、iproute2、unshare、iptables/ip6tables 的 nf_tables 后端和 nft。要求普通用户可以创建独立用户和网络命名空间。隔离失败就停止，无宿主规则回退。Docker 自检额外要求可访问本机系统 Docker、Compose 和静态 `/usr/bin/busybox`。
- [客户端](client.py)的 `SOURCES` 固定三仓提交及文件清单，从 Git 导出公开测试输入和探针。更换版本前核对样本、隔离条件和脚本，按需更新提交与路径，重新部署并复验。未提交的业务代码不随包上传。
- [安装器](install.py)先检查目录和摘要，再将入口原子切换到 `~/moon-lab/releases/<清单 SHA-256>/lab.py`。已提交的任务仍使用原版。重复安装同一版本会重新核对文件。目录仅当前账户可访问。没有修改 AppArmor、sudo、Docker 服务、开机启动或 SSH 配置。
- [运行器](lab.py)只接受表中的固定任务，不接收外部命令、目标地址或自定义规则。命名空间仍共享宿主内核。宿主 Docker 套接字权限很高，只在可信账户下运行已审阅的[容器自检](docker_smoke.py)。M9 三例、独立留出集、生产网络与真实集群都不在本批范围。

# 外部项目接入说明

Moon-Fwcheck 目前只有团队配套仓复用记录，见[生态职责](ecosystem.md)。团队之外的真实项目集成、公开反馈和可复查结果仍待发生。本页只提供接入步骤，不把示例或配套仓写成外部采用。

## 库调用

```sh
moon add Dieci-Faust/moon_fwcheck@0.5.0
```

解析、单包追踪和 SARIF 报告使用根包公开接口，见[库调用示例](../README.md#库调用示例)。范围比较使用 `Dieci-Faust/moon_fwcheck/range`：

- `Query::new` 构造类型化查询
- `PolicyPair::new` 保存两份规则字节
- `compare` / `compare_query` 比较一次
- `PolicyPair::compare_batch` 按顺序比较多个查询
- 完整格提供 `left_stop` 和 `right_stop`

未知必须保持未知。不要把 `UNKNOWN` 改写成放行或丢弃。

## 命令行

```sh
moon run cmd/main -- compare-range before.rules after.rules query.json
moon run cmd/main -- compare-range before.rules after.rules query.json --partition adaptive
```

默认分区是 `global`。`local` 保持原局部切点。`adaptive` 是已接入生产的自适应分区，格子编号和预算消耗可以与前两种不同。

## 独立复核

小域报告可用 [`scripts/check_m25.py`](../scripts/check_m25.py) 复算。检查通过只说明报告与给定输入相符。

## 采用证据

外部采用需要仓库外的真实项目完成集成，并留下可复查的输入、版本和结果。维护者收到这类材料之前，本项保持未完成。

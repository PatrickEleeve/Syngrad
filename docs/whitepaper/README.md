# Syngrad whitepaper

**Verifiable training and distributed compute** · December 2026

[English LaTeX source](main.tex) · [中文导读](#中文导读) · [Reproduction guide](../BENCHMARKING.md#whitepaper-evaluation-reproduction-pipeline)

This edition describes [v0.5.0](https://github.com/PatrickEleeve/Syngrad/tree/v0.5.0)
at `f4e5d00`, runtime 54 and FL protocol 13. The public-testnet candidate
uses synthetic workloads, a seed audit policy and an on-chain reward halt.
The [manifest](../../protocol/current-capabilities.json), [compatibility record](../COMPAT.md)
and [candidate genesis](../../chain/specs/production-genesis-patch.json)
specify the implementation and its settings.

## Build the PDF

From the repository root with Tectonic installed, run

```sh
tectonic docs/whitepaper/main.tex
```

The result is `docs/whitepaper/main.pdf`. For Overleaf, upload this directory
with its subdirectories and select `main.tex` as the main document. The
[generated tables](sections/generated/) are included. To refresh them from
the checked-in CSVs, run `python scripts/make_whitepaper_tables.py` at the
repository root. The [benchmark guide](../BENCHMARKING.md#whitepaper-evaluation-reproduction-pipeline)
covers regenerating the underlying data.

## 中文导读

**一份模型更新能证明多少训练工作？** 假设三个站点共同训练一个模型。
其中一个站点跳过训练，却提交了格式正确、哈希一致的更新。另一个站点完成了训练，
但验证器暂时读不到它的证据。Syngrad 需要区分这两种情况，避免把基础设施故障归咎于工作节点。

### 从提交到结算

工作节点先固定数据集、训练轨迹、量化更新和加掩码后的上传内容。链上随后决定是否抽查。
聚合方根据随机选中的坐标核验提案，见证委员会对聚合结果投票。同一任务的分片可以
分别重试，单个分片成功不能让整个任务提前进入下一轮。出块和最终确认由 DPoS 选出的
验证人通过 Aura 和 GRANDPA 完成，训练审计不参与选链。详见英文稿第 1 至 2 节。

### 抽查如何发现问题

每份提交被常规审计抽中的概率为 25%。协议 13 抽取五个不同训练步骤，其中三个连续。
验证器在这三个步骤中沿用自己重算的模型参数和优化器状态，检查误差是否累积。
五步全部复算并通过相关校验，才可以投通过票。未抽中的步骤仍有不确定性。

已认证的证据与承诺冲突时，验证器可投失败票。若链上摘要已按时提交，但存储或重放环境
不可用，验证器应弃权。工作节点错过应由自己提交的链上摘要期限则有独立处罚规则。
详见第 3 至 4 节。

### 隐私和奖励的边界

安全聚合通过掩码保护单个更新。T1 审计仍会向获授权的委员会披露抽中步骤的原始批次，
每次最多 256 条记录。按五个等大批次计算，每批最多 51 条。原始记录披露单独计数，
不能用差分隐私预算抵消。

候选网络在治理层暂停奖励。暂停期内的工作不会事后补发奖励。通用计算另有任务准入、
签名回执和验收规则，目前限于运营方预先登记的工作负载，候选配置关闭了这类任务的准入。
详见第 5 至 7 节。

### 如何判断实验证据

[本地 CPU 演示](data/local_demos.json)记录了 15 次诚实提交通过、4 次伪造提交被识别，
以及验证器故障时零罚没的结果。该演示检查所有活跃节点，使用内存账本。
[双机 GPU 断网恢复](../WAN_SERVICE_RECOVERY.md)是早期开发链的独立实验。
两类结果都不能证明当前版本已通过异构设备校准。第 8 至 10 节分别说明实测范围、
模拟假设和部署前仍需完成的验证。

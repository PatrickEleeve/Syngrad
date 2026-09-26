# 审计轨迹绑定修复的独立评审范围

状态：针对锁定 `aeb4faa` 实验线的后续评审说明。

更新（ADR 0042）：参数轨迹连续性已在代码层实现为 reveal v2。worker 公开全部
`k` 个叶的纯哈希原像，auditor 重建 `transcript_root`，并逐步检查
`H(θ)` 首尾相接。两个 Merkle 拼接反例在相邻 `[0,1,2]` 和有间隔的抽样下
均返回 FAIL。reveal 自身的 task/epoch/shard 标签不符也会 FAIL。ADR 0043
进一步公开种子的 beacon：auditor 按被审计的 task/epoch/shard 重算种子，并要求
该 beacon 与 DP 信封中已验证的链 beacon 相同，旧轮次重提交因此 FAIL。协议
版本、叶格式、SCALE 和签名域均未改变。ADR 0045（PoTT v2）把状态承诺改为
可按坐标打开的分块 Merkle 根。审计从 beacon 选出 16 个坐标，要求提交的更新
满足 `update ≈ clip·(θ_k − θ_0)`，结束状态与提交更新因此被绑定。v2 下缺少
任一打开材料都是 FAIL。ADR 0046 让 worker 从链上 `FinalizedEpochRounds` 和
DA 哈希链重建每个 epoch 的起始全局模型，不再信任聚合器的副本；审计也把
打开的 `θ_0` 坐标与之比对。以下仍未关闭：优化器状态连续性，以及下文要求的
真实 admission / V5 envelope / 开发链证据。因此外部安全结论仍不扩大。

## 要解决的具体问题

诚实 recorder 检查参数连续性，不能约束可以自己计算叶和 Merkle 树的 worker。
审计器需要可检查的证据来绑定相邻参数和优化器状态、可信起始 checkpoint、
结束状态与本轮提交更新。只在抽到相邻两步时比较参数，不能关闭非相邻采样
留下的轨迹缺口；只核对 reveal 自己声明的终点，也不能关闭提交更新绑定。

原 Documents 工作区已有 `trajectory.py` 及 PoTT V3 修复候选。本次只确认它们
与实验基线不同，未给它们构建/运行认证。优先检查和移植必要的既有设计，避免
另造证明系统；不能把旧分支的修复整体覆盖到 spec 39 / protocol 6 上。

## 独立变更应当交付的证据

- 一个完整的现有接口映射：训练 session → 承诺 → envelope → verifier →
  committee → settlement，明确各 root 是谁创建、在哪里校验及在何时冻结。
- 固定 CPU/优化器支持范围的状态边界承诺；不支持的执行配置是 INCONCLUSIVE。
- task/epoch/shard/worker/protocol、初始 checkpoint、向量布局/量化/
  update root 的可信来源和规范编码。多个独立 root 同时被签名不等于它们有
  计算关系，必须验证关系。
- 使用本次合法 Merkle 拼接反例作为失败的安全契约；修复后在相邻诊断集合
  和正常 m=3 采样下分别验证，不把一次偶然抽中当成整个轨迹已绑定。
- 已有旧任务/轮次/不同 worker 反例必须经过真实 admission 和协议 5 envelope
  检查，再依据实际结果确认影响；当前本地 API 证据不能替代该测试。
- 对涉及格式的变更单独更新兼容性说明、迁移/重置方案、协议/运行时版本和
  Rust/Python golden vectors。保持现有三态和“不把基础设施故障罚给 worker”
  的语义。

关闭条件是新版本的反例回归、真实开发链接入/最终状态和受限支持范围均有证据，
而不是把本次测试的 `xfail` 标记删除。关闭之前不扩大正式校准或对外安全结论。

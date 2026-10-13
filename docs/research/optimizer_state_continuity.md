# 优化器状态连续性：设计说明

状态：已决定并实现。运营方于 2026-10-13 选择 ADR 0049 的选项 (i)，§3 的方案
以 PoTT v3 实现（实现细节见 ADR 0049 的 Implementation 一节）。§6 的两个合约
已从严格 xfail 变为普通回归测试。下文保留为设计分析，基线 `c9d132b`（spec 40 /
`FL_PROTOCOL_VERSION` 6 / PoTT v2）。

## 1. 问题

PoTT 叶（`pott.transcript_leaf`）是

```
leaf_i = H(i ‖ H(θ_{i-1}) ‖ H(o_{i-1}) ‖ H(θ_i) ‖ gnorm_i)
```

叶里只有 `o_{i-1}`（`optimizer_before`）。ADR 0042 的骨架检查只把参数首尾相接
（`state_before[i] == state_after[i-1]`）。单步重执行
（`step_reexec._prime_optimizer_state`）原样载入 reveal 中的 `optimizer_before`，
只把重算出的 `θ_i` 与 `state_after` 比较。因此：

1. **每一步的 `o_{i-1}` 都可由 worker 自由选择。** 它被叶哈希绑定，但没有任何
   检查把它与上一步执行后的优化器状态联系起来。
2. **轮起点 `o_0` 不受约束。** 没有检查要求它为空；而且诚实路径本身也不为空：
   worker 在各轮之间复用同一个 `trainer`，只通过 `load_state_dict` 重载全局模型，
   优化器缓冲区跨轮延续。审计者无法从链上重建它（ADR 0046 只覆盖 `θ_0`）。

**SGD momentum（`mnist-cnn`，μ=0.9）。** PyTorch 的更新是 `b' = μ·b + g`，
`θ' = θ − lr·b'`。在每一步前把缓冲区设为 `b = −δ/(lr·μ)`，这一步就落在
`θ − lr·g + δ`，即诚实梯度步加上攻击者选定的漂移 δ。被抽中的步逐坐标精确通过
重执行，参数链也完整。ADR 0045 的 `update ≈ clip·(θ_k − θ_0)` 绑定随后会忠实地
把被操控的终点认作“训练结果”。

**单独放开 `o_0` 同样足够。** 即使之后每步都诚实延续，`b_0` 对 `θ_k` 的累计
位移约为 `lr·b_0/(1−μ) = 10·lr·b_0`，而 `b_0` 无界。

**AdamW（`lora`）。** `m`、`v`、`step` 都可自由选择，每坐标的更新幅度约为
`lr·m̂/√v̂`，把 `v` 取小即可放大。另有一个独立问题：在 `scale_log2 = 16` 下，
`v ≈ g²` 常低于一个量化单位，格内的自由度会被 `1/√v̂` 放大。

`demo` / `demo-v2` 使用无状态 SGD（`o_i` 恒为空），不受影响。

### 严重性：这是投毒 / 操控通道，不是搭便车

两种伪造都**不节省算力**：每一步仍要在承诺的 PRF batch 上做一次真实的前向和
反向（伪造只改优化器缓冲区），所以 S8 的经济模型（`C_round` 以节省算力为攻击
收益）不受影响，跳步类攻击的检测界也不变。被破坏的是另一个性质：**“提交的
更新由诚实训练产生”**。攻击者可以付出与诚实训练相同的成本，把提交的更新导向
任意方向（投毒、植入后门、引向特定模型），而审计给出 PASS。因此它的威胁模型
是完整性 / 投毒，收益不以 `C_round` 衡量，不能用 S8 的押金不等式论证威慑。

## 2. 选项 A 的精确定义（待指挥 / 用户决定）

上一版中的“A”有歧义。实际上是两个独立的规则：

**A1：只有无状态优化器才可校准（所有步）。**
- 检查：在链钉定的执行策略下（ADR 0044 指纹匹配的路径），骨架中**每一个**
  `optimizer_before` 哈希都必须等于 `state_hash([], scale_log2, version)`；否则报
  `execution_profile_mismatch`（FAIL）。这是精确的哈希比较，没有浮点容差，在
  全部 k 步上执行（v2 骨架已完整公开）。
- 对诚实 worker 的含义：带动量的 SGD 从 i≥1 起每一步都会违规，所以 A1 本质上是
  “带状态优化器不得进入校准 profile”。它关闭了两个缺口，代价是不再支持这类
  优化器。
- worker 改动：demo / demo-v2 无需改动。mnist-cnn 要么改为 `momentum=0`
  （`model_zoo.py`，训练动力学改变），要么不再签发校准策略（只能得到
  INCONCLUSIVE）。lora（AdamW）同样不可校准。

**A2：只钉住起点（仅 step 0）。**
- 检查：骨架第 0 项的 `optimizer_before == state_hash([], …)`；否则 FAIL。
- worker 改动：每轮开始前清空优化器状态（`optimizer.state.clear()`，在
  `pott_session.begin_round` 之前）。动量预热约 1/(1−μ) ≈ 10 步。
- 只关闭 `o_0` 缺口（反例 b），**不能**阻止逐步操控（反例 a）。

**两者共同的重新钉定与影响。**
- `transcript_audit.py`、`pott_session.py`、`worker.py`、`model_zoo.py` 都在
  `RUNTIME_SOURCE_FILES` 中，所以 `source_sha256` 会变，**所有**策略指纹都要重新
  钉定。若 mnist-cnn 改为 `momentum=0`，`optimizer_groups` 也会变。
- 校准活动：demo / demo-v2 的训练动力学不变，但指纹变了，需要重跑校准流程以
  签发新策略（可复用既有 ε 的结论，但 B4 证据链记录的是旧指纹，需要重新签署）。
  mnist-cnn 若改动力学（A1 改动量，或 A2 加每轮重置），已有的 E0/E2 和 B4 数据
  就作废，必须重新采集。
- 在途轮次：新审计器的指纹与旧策略不匹配，按 ADR 0044 会弃权
  （INCONCLUSIVE，不罚没），直到新策略上链。新规则不会追溯地对旧轮次报 FAIL。
  代价是在旧策略到期前，这些轮次实际上处于不审计状态。
- 链上无改动：spec_version、`FL_PROTOCOL_VERSION`、SCALE 都不变。

## 3. 不改叶格式加入 optimizer_after 承诺的评估

**结论：不需要改叶。** 第 i 步执行后的优化器状态 `o_i` 已经作为
`optimizer_before` 被承诺在叶 i+1 中，而且所有叶在 beacon 之前一次性进入同一个
`transcript_root`，v2 骨架也公开了全部哈希。所以“增加 optimizer_after 承诺”等价于
扩展检查 4：

- 对每个被审计的步 i（i < k−1），重执行同时返回步后的优化器状态 `o_i'`。reveal
  额外携带叶 i+1 的 `optimizer_before` **原像**向量，审计器先核对它与骨架中
  `opt_before[i+1]` 的哈希一致，再按容差 ε_opt 比较 `o_i'` 与它。不能只比较
  哈希：诚实的跨机浮点差异落在量化格边界时，精确哈希比较会误报。
- 只需打开相邻叶的这一个向量，不需要完整审计 i+1。
- 最后一步 k−1 没有后继叶，`o_k` 不受检查；在每轮重置（A2）之后它不影响任何
  东西。
- 平局分支（ADR 0048）需要按分支产生 `(θ, o)` 候选对。

**检测率。** 伪造第 j 条边（`o_{j-1}` 不等于第 j−1 步的真实结果），当且仅当
第 j−1 步被抽中时才会被发现。概率约为 m/k，这与参数伪造的抽查界（FLPOW §0
界 1）相同。把 `H(o_i)` 写进叶 i（PoTT v3 叶格式）**不会提高**这个概率，因为
攻击者可以让叶 i 的 `o_after` 与叶 i+1 的 `o_before` 一致，而把不一致留在只有
重执行才能发现的地方。因此改叶没有收益，只有成本（Rust 孪生实现、golden
vectors）。

后果：反例 a 伪造了 k−1 条边，任一审计都会发现。但**只伪造一条边**的攻击者
（一个大的 `b`，位移约 10·lr·b，其余诚实）每轮只有约 m/k 的概率被发现
（k=50 时为 6%，k=500 时为 0.6%）。由于投毒收益不以 `C_round` 衡量（§1），
这个残余风险需要单独的威慑论证或训练侧防御（如 S6 的稳健统计）。

**版本影响。** reveal 必须在新版本下强制携带后继原像，否则 worker 可以省略它
（ADR 0045 §4 的逻辑）。所以仍需带内版本（hyper 预像中 `"pott_version": 3`），
但叶、`state_hash`、`transcript_root` 格式不变，叶的 golden vectors 不变。在钉定
v3 的策略下，v2 预像报 `execution_profile_mismatch`。链上无改动。

## 4. 其他选项（简述）

- **opt_root 单独成树**：与 §3 等价，多一个根，没有好处。
- **服务器端优化器（FedAvgM / FedAdam）**：本地只跑无状态 SGD，动量放在聚合层，
  由 ADR 0046 的已验证全局模型链推导。它从根本上消除了不可审计的本地状态，但
  改变了训练语义，属于研究项。
- **AdamW**：需要为优化器状态单独设量化尺度（或对 `v` 用对数域编码）后才能
  支持，在此之前保持 INCONCLUSIVE。

## 5. 建议

1. 短期在 A1 和 A2 之间由指挥 / 用户决定。A1 立即关闭两个缺口，但让
   mnist-cnn / lora 不可校准；A2 改动小，只关闭 `o_0`。两者都需要重新钉定所有
   指纹（§2）。
2. 中期按 §3 实现“A2 + 后继原像容差比较”（pott_version 3，不改叶），先只支持
   SGD momentum，并做 ε_opt 的跨机校准。
3. 在单边伪造的威慑论证完成之前，不扩大对外的完整性结论。

## 6. 回归合约

`experiments/audit_campaign/test_campaign.py`（k=4，mnist-cnn，审计集合为
相邻 `[0,1,2]` 和有间隔 `[0,2,3]`）：

- 对照（应通过）：`test_forged_momentum_really_steers_every_step` 证明每个伪造步
  恰好等于“空优化器状态下的梯度步 + δ”，参数链完整，终点偏离诚实轨迹超过
  10ε；`test_injected_initial_momentum_really_shifts_the_trajectory` 证明非零
  `o_0` 之后的链完整，终点同样偏离。
- 严格 xfail：`test_security_contract_rejects_forged_momentum` 和
  `test_security_contract_rejects_injected_initial_momentum`，在当前代码上
  审计结论为 PASS（`--runxfail` 可见 `'pass' == 'fail'`）。A2 应使后者通过；
  §3 的方案应使两者都通过。

关闭条件仍以 `audit_binding_followup.md` 为准：经过真实准入与开发链证据，并在
受限支持范围内完成跨机校准。

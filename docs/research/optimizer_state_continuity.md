# 优化器状态连续性：设计说明

状态：设计草案，未实现。基线 `c9d132b`（spec 39 / `FL_PROTOCOL_VERSION` 6 /
PoTT v2）。承接 `audit_binding_followup.md` 中仍未关闭的“优化器状态连续性”一项。
本文的攻击推导来自代码阅读，尚未写成回归测试；实现的第一步就是把它们写成
回归测试（见末节）。

## 1. 问题

PoTT 叶（`pott.transcript_leaf`）是

```
leaf_i = H(i ‖ H(θ_{i-1}) ‖ H(o_{i-1}) ‖ H(θ_i) ‖ gnorm_i)
```

其中只有 `o_{i-1}`（`optimizer_before`）而没有 `o_i`。ADR 0042 的骨架检查只把
参数首尾相接（`state_before[i] == state_after[i-1]`，
`transcript_audit.py` 的 `_check_trajectory`）；单步重执行
（`step_reexec._prime_optimizer_state`）原样载入 reveal 中的 `optimizer_before`，
只把重算出的 `θ_i` 与 `state_after` 做 L∞ 比较。因此：

1. **每一步的 `o_{i-1}` 都可由 worker 自由选择。** 它被叶哈希绑定，但没有任何
   关系把它和上一步的结果联系起来。
2. **轮起点 `o_0` 不受约束。** 没有检查要求它为空；而且诚实路径本身也不为空：
   worker 在各轮之间复用同一个 `trainer`，只通过 `load_state_dict` 重新载入全局
   模型（`worker.py` 中 `global_model_verified` 一段），优化器缓冲区则跨轮延续。
   审计者无法从链上重建它（ADR 0046 只覆盖 `θ_0`）。

**后果（SGD momentum，`mnist-cnn`，μ=0.9）。** PyTorch 的更新为
`b' = μ·b + g`，`θ' = θ − lr·b'`。对任意目标 `θ_i`，取
`b = ((θ_{i-1} − θ_i)/lr − g)/μ`，其中 `g` 是在 `θ_{i-1}` 和 PRF 选定 batch 上的
诚实梯度。这样，任何被抽中的步都能逐坐标精确通过重执行。worker 可以让轨迹
走向任意终点（投毒模型、替换数据训练出的模型），而 ADR 0045 的
`update ≈ clip·(θ_k − θ_0)` 绑定会忠实地把这个终点认作“训练结果”。它不节省
算力（每步仍要一次前后向），但完整性失效了：审计在构造上无法区分真实训练和
受操控的轨迹。

**AdamW（`lora`）更糟。** `m`、`v`、`step` 都可自由选择。对任意 `v' > (1−β₂)g²`
都可解出非负的 `v`，然后由 `m'` 反解出 `m`。每坐标的更新幅度约为
`lr·m̂/√v̂`，可通过把 `v` 取小而任意放大。另有一个独立问题：在
`scale_log2 = 16` 下，`v ≈ g² ~ 1e-6` 低于一个量化单位，所以即使将来做了链接，
`v` 在一个格内的自由度也会被 `1/√v̂` 放大。

**即使逐步链接，单独放开 `o_0` 仍然足够。** 动量项按 `μ^j` 衰减，`b_0` 对
`θ_k` 的累计位移约为 `lr·b_0/(1−μ) = 10·lr·b_0`，而 `b_0` 无界。因此 `o_0` 必须
被钉死，而不仅仅是 `o_i` 首尾相接。

`demo` 族使用无状态 SGD（`o_i` 恒为空），不受影响。

## 2. 选项

**A. 收缩支持范围（只做验证器规则）。** 在链钉定的执行策略下（ADR 0044），要求
骨架中每一步 `optimizer_before == state_hash([], version)`；否则报
`execution_profile_mismatch`（FAIL），带状态的优化器任务记为不受支持
（INCONCLUSIVE，按 ADR 0044 的做法不准入校准 profile）。这是验证器规则变更，
不改格式。代价：mnist-cnn / lora 在生产 profile 中不可审计，直到 B 落地。

**B. PoTT v3：链接优化器状态并钉住起点。**
- 叶 v3 增加 `H(o_i)`：
  `H("…-leaf-v3" ‖ i ‖ H(θ_{i-1}) ‖ H(o_{i-1}) ‖ H(θ_i) ‖ H(o_i) ‖ gnorm)`。
- 骨架检查增加 `opt_before[i] == opt_after[i-1]`，以及 `opt_before[0] == H_v([])`。
- 重执行同时比较 `o_i`：reveal 增加 `optimizer_after` 向量，`TorchStepReexecutor`
  返回步后优化器状态，再按容差 ε_opt 比较。只链接哈希而不比较重算出的 `o_i`
  是无效的，worker 仍可在 `o_i` 中写入任意值。
- worker 在每轮起点重置优化器（`optimizer.state.clear()`），让 `o_0 = ∅` 对诚实
  worker 成立。这是常规的 FedAvg 本地行为；动量预热约需 1/(1−μ) ≈ 10 步，
  对 k ∈ [50, 500] 的影响很小，但需用 `long_run_convergence` 和 mnist-cnn 校准
  确认。
- 存储：`RoundStateStore` 已保存每步的 `optimizer_before`，`o_i` 就是下一步的
  `optimizer_before`，只多保存最后一步的值。

**C. 优化器状态单独成树（opt_root）。** 与 B 等价，但多一个根，并多一份
“多个 root 同时被签名不等于有计算关系”的负担（followup 文档的要求）。没有好处，
不推荐。

**D. 服务器端优化器（FedAvgM / FedAdam）。** 本地只跑无状态 SGD，动量放在聚合
层，并由 ADR 0046 的已验证全局模型链推导。它从根本上消除了不可审计的本地状态，
但改变了训练语义和收敛性，属于研究项。

AdamW 的低于量化格问题，在 B 中仍需单独处理：可以为优化器状态单独设
`opt_scale_log2`，或对 `v` 使用对数域编码。在这之前，AdamW 即使在 v3 下也应
保持不受支持（INCONCLUSIVE）。

## 3. 建议

1. **立即做 A**，关闭生产 profile 上的漏洞。改动小，不改格式；带反例回归
   （伪造动量 / 注入 `o_0` 的 reveal 必须 FAIL）。
2. **做 B 作为 PoTT v3**，先只支持 SGD momentum（mnist-cnn）。worker 侧逐轮重置
   优化器，并做收敛与 ε_opt 的跨机校准。
3. AdamW 等到优化器状态量化方案定下来再纳入；D 记为长期研究项。

## 4. 协议版本影响

- **A**：链上不变。`spec_version`、`FL_PROTOCOL_VERSION`、SCALE、envelope、签名域
  都不变。但审计器源码被 ADR 0044 指纹覆盖，改动后需要按既有流程重新钉定执行
  策略指纹，并重跑校准。
- **B**：链外传输格式变更，按 ADR 0045 的方式做带内版本：hyper 预像中
  `"pott_version": 3`，新的叶域分隔，骨架/reveal 增加 `optimizer_after`。
  `transcript_root` 在链上仍是不透明的 32 字节，所以 runtime / SCALE /
  `FL_PROTOCOL_VERSION` 不变。在钉定 v3 的策略下，v2 预像报
  `execution_profile_mismatch`（FAIL），防止用旧版本逃避检查。需要更新：Rust
  孪生实现与 golden vectors、`docs/COMPAT.md`、协议清单（FL-001），以及新的 ADR。
  worker 的逐轮重置会改变训练轨迹，已有校准数据需要重新采集。
- 两者都保留三态语义：基础设施或支持范围缺失记为 INCONCLUSIVE，worker 可选择
  的缺失记为 FAIL。

## 5. 关闭条件

- 反例回归：(a) 逐步伪造 `optimizer_before` 以命中目标 `θ_i`；(b) 注入非零 `o_0`；
  (c) 链接后在格内篡改 `o_i`。三者分别在相邻诊断集合和正常 m=3 抽样下 FAIL。
- 诚实的 mnist-cnn 轮在跨机校准中 0 误报；ε_opt 记录在校准报告中。
- 按 followup 文档的要求，经过真实准入与开发链证据后，才扩大对外的安全结论。

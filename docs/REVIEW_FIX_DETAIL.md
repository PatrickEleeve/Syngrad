# FLChain 全模块代码审查与修复明细

> 日期：2026-08-04 · 分支：`main`（工作区未提交）
> 方式：12 个并行审查子代理 + 12 个并行修复子代理，全部静态审查（未运行链/编译由验证阶段覆盖）

---

## 0. 概述

### 0.1 审查范围

| 分组 | 模块 | 代码量 |
|---|---|---|
| Rust 链上（7） | `privacy`、`aggregation`、`fl-pow`、`task-registry`、`rewards`、`dpos`、`runtime+node` | ~32k 行 |
| fl Python（3） | 核心管线、链上集成、加密/审计 | ~23k 行 |
| 工具（2） | `simulation`、`scripts` | ~7.5k 行 |

### 0.2 发现统计

- **High ×24、Medium ×59、Low ×68**（共 151 条），其中 15 条标注 `needs confirmation` 由修复阶段逐一核实。
- 密码学/算术内核（VSS 重建、范围证明、Shamir 插值、掩码抵消、rewards 代币数学、aggregation 重放绑定）经逐项推演**未发现缺陷**。

### 0.3 修复统计

- 12 个模块共 **~140 项 findings 已修复**；少量以"注释说明"或"跳过（有充分理由）"处理，见 §5。
- 验证期由测试/编译暴露并修复 **5 个新增问题**（§3）。

---

## 1. 审查发现汇总

| 模块 | High | Medium | Low | 关键发现 |
|---|---|---|---|---|
| fl-pow | 3 | 3 | 4 | 非事务性写入、难度可博弈、DP 预算按自报 sigma |
| aggregation | 2 | 3 | 4 | 首个提交者固定 vector_len、alignment 残留喂奖励 |
| task-registry | 2 | 6 | 6 | 重复分配、存储无界增长 |
| rewards | 2 | 2 | 4 | 信誉被批大小操纵、信誉永不下降 |
| dpos | 0 | 4 | 6 | 选举路径分叉、slash 追踪错位 |
| privacy | 2 | 3 | 5 | 掉线恢复单坏份额中止、掩码语义混用 |
| runtime+node | 1 | 3 | 3 | Live 链创世 dev 密钥 |
| fl 核心管线 | 4 | 8 | 6 | 跨分片 dropout 轮次死锁 |
| fl 链上集成 | 2 | 8 | 9 | sudo 静默回退 worker 密钥 |
| fl 加密/审计 | 3 | 7 | 6 | DP 噪声种子可自选 |
| simulation | 2 | 7 | 7 | RDP 公式与真实 accountant 脱节 |
| scripts | 1 | 5 | 8 | sudo kill_storage 清空审计 |

---

## 2. 修复明细（按模块）

### 2.1 privacy crate（10/10 修复）

文件：`privacy/src/**`、`privacy/python/src/lib.rs`、`privacy/tests/*`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `secure_agg/recovery.rs:43-55` | 掉线恢复改为跳过坏份额继续重建（`let Ok(share) = ... else { continue; }`），保留阈值与公钥兜底校验；测试改为 `forged_share_is_skipped_recovery_succeeds` |
| High-2 | `secure_agg/protocol.rs:6-30` | `aggregate_masked_values` 加大段"仅测试/模拟用、私钥不得离开 worker"警告，明确与残差抵消语义不可混用（数学未改） |
| Med-3 | `vss/protocol.rs:24-57` | `VssBundle` 加安全警告，机密 witness 字段逐个标注 SECRET，注明验证方不需要 witness |
| Med-4 | `vss/protocol.rs:13-92` | 新增 `VssError`，`prove_secret*` 返回 `Result`、入口调 `validate_structure()`、`assert!` 换 `SecretOutOfRange`；同步 PyO3 包装与 fl-pow 调用点 |
| Med-5 | `secure_agg/masking.rs:33-38` | `center_lift` 对 `mask_modulus_bits==0` 提前返回 0（饱和处理） |
| Low-6 | `secure_agg/protocol.rs` | 见 High-2 文档警告 |
| Low-7 | `secure_agg/masking.rs` | 新增 `is_valid_peer_public_key`，拒绝全零/非规范 X25519 公钥与全零共享密钥 |
| Low-8 | `dp/accountant.rs:80-89` | 负采样率按 q=1 fail-closed（与 NaN 一致） |
| Low-9 | `vss/reconstruct.rs` | 份额 prime 必须属于 `crt_primes` 且互异，否则报错 |
| Low-10 | `vss/verify.rs` | `verify_bundle_with_context` 交叉校验 `lifted_secret % prime == residue` |

### 2.2 fl-pow pallet（11/11 修复）

文件：`chain/pallets/fl-pow/src/**`、runtime/rewards 的 Config 接线

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `lib.rs:1191,1522,1967` | `submit_commitment`/`vote_audit`/`close_audit_vote` 加 `#[frame_support::transactional]`，消除幻影 cohort/审计导致的误 slash |
| High-2 | `lib.rs:2231-2253` | `epoch_round_time_ms` 把观测跨度 clamp 到 `[target/2, 2·target]`，攻击者无法再拉伸难度 |
| High-3 | `verification.rs:174-187` | 新增 `MaxDpSigmaQuantized`（σ=5.0），sigma 校验改区间 `[min,max]`，`DpSigmaTooHigh` 错误 |
| Med-4 | `lib.rs:1248-1258`、`vrf.rs` | 保留严格 VRF 新鲜性（放宽会削弱 audit 抗 grind），注释 worker 侧重试策略 |
| Med-5 | `lib.rs:1291-1306` | 拒绝 `round_epsilon_milli == u64::MAX`（σ=0 无限预算哨兵） |
| Med-6 | `verification.rs:151-157` | 新增 `MaxSamplesPerRound`（1e6），`0 < num_samples <= max` 校验 |
| 跨模块 High-1 | `verification.rs:515-524` | `vector_len >= sketch_dim` 且 `<= MaxVectorLen`（2e9），配合 aggregation 守门 |
| Low-7 | `lib.rs:1591,1901,2001` | `2*members` → `saturating_mul` |
| Low-8 | `lib.rs:2262-2285` | `audit_entropy` 跳过默认零哈希块 |
| Low-9 | `lib.rs:1490-1501` | VRF beacon 记录与重算差异加注释 |
| Low-10 | `types.rs`、`lib.rs:1166`、`verification.rs:260` | 新增 `MAX_WORKER_STD_QUANTIZED`，拒绝超界 std |

新增测试：`dp_sigma_above_maximum_is_rejected`、`zero_or_huge_num_samples_is_rejected`、`zero_sigma_is_rejected_even_with_an_unbounded_budget`、`update_worker_record_rejects_absurd_std`。

### 2.3 aggregation pallet（8 修复 + 1 注释）

文件：`chain/pallets/aggregation/src/lib.rs`、`tests.rs`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `do_submit_openings` | 新增 `vector_len >= sketch_dim` 守门（`VectorLenTooSmall`），首个提交者无法钉死坐标空间 |
| High-2 | `open_round`/`record_alignment` | 新 attempt 打开时清理旧 alignment 条目，失败轮残留分数不再进结算 |
| Med-1 | `do_propose_aggregate:1736-1740` | legacy skip 仅当存在 legacy commitment 时允许；空参与者轮返回 `OpeningsRequired` |
| Med-2 | `do_prune_round` | prune 时清理 `RoundAlignment` |
| Med-3 | `lib.rs:561-568,2275-2304,2162-2181` | `RoundAlignment` 键改 `(ShardIndex, AccountId, i32)`，跨分片分数取平均（与文档一致） |
| Low-1 | `lib.rs:2362` | 阈值 `saturating_mul(2).div_ceil(3)` |
| Low-2 | `do_finalize_seed` | 判定 seed grind 窗口有界且固有，加注释不改行为 |
| Low-3 | `do_propose_aggregate` | `checkpoint_cid` 非空校验（`CheckpointCidEmpty`），注明信任边界 |
| Low-4 | `open_round` | `clear_prefix` 上限改无界 |

### 2.4 task-registry pallet（13 修复 + 1 跳过）

文件：`chain/pallets/task-registry/src/**`、runtime/其余 pallet 测试的 Config 接线

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `lib.rs:963-967` | `assign_task` 仅允许 `Pending` 状态 |
| High-2 | `lib.rs:133,251,893-896,1013-1019` | 新增 `MaxActiveTasks`（10k）+ `ActiveTaskCount`，完成任务清理关联存储并释放名额 |
| Med-3 | `lib.rs:998-1006` | `complete_task` 要求 `Assigned`，`TaskAlreadyCompleted` |
| Med-4 | `scheduler.rs:39-73` | 同一任务内按 `max_concurrent_shards` 限流 |
| Med-5 | `scheduler.rs:12-26` | 自报 `bandwidth/gpu/max_shards` clamp，reliability 恢复主导 |
| Med-6 | `types.rs:43-49` | 当时明确 Cancelled 无写入点；spec 34 已进一步区分正常完成（退还未抽取 escrow）与仍未定义的未来 cancellation 政策 |
| Med-7 | `lib.rs:869-878` | `crt_prime` 两两互异且 >1 校验 |
| Med-8 | `lib.rs:1766-1778` | observer 当前 epoch 为空时回退处理上一 epoch 遗留任务 |
| Low-9 | `lib.rs:1812-1824` | 标记 Assigned 前预检 `EpochAssignments` 容量 |
| Low-10 | `lib.rs:1830-1840` | 转换失败时移除任务 + 新事件 `TaskAssignmentFailed` |
| Low-11 | `lib.rs:1042-1048` | 签名账户仅可调度 `epoch <= current_epoch` |
| Low-12 | `lib.rs:916` | `NextTaskId` 用 `checked_add` |
| Low-13 | `lib.rs:730,740` | 入参改名 `_reliability_bps` 并注释 |
| Low-14 | `lib.rs:863-866` | `min_train_steps > 0` |
| Low-7 | — | 权重硬编码：跳过（需专项 benchmark） |

新增 5 个 error 变体 + 1 个 event；5 处 Config impl 同步补 `MaxActiveTasks`。

### 2.5 rewards pallet（7 修复 + 1 注释）

文件：`chain/pallets/rewards/src/lib.rs`、`tests.rs`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `lib.rs:960-1021` | 信誉增量改用 worker 自身 `quality_factor_bps`，与 settlement 批大小完全无关；删 `weight_parts/100_000` |
| High-2 | `lib.rs:650-661,712-717,1004-1007` | `reputation_of` 返回原始存储值，DEFAULT 仅作首次初始值，信誉可跌破 7000 |
| Med-3 | `lib.rs:364-385,850,1216-1224` | 新增 `EpochAuditFailureSlashed` 幂等标记，同 epoch 迟到失败不叠加 slash |
| Med-4 | `lib.rs:570-582` | 核实 aggregation 侧有完整 leader 惩罚（`AggregatorSlashReason` + `slash_leader`），仅加归属约束注释 |
| Low-5 | `lib.rs:428,1160-1162,1066,1078-1083` | `EpochSketchTasksOverflow` 标记，溢出贡献不可结算 |
| Low-6 | `lib.rs:1124-1130` | `on_verified_commitment` 对已结算 epoch 直接返回，不再划扣 escrow |
| Low-7 | `lib.rs:643,668-675` | `SLASH_ESCALATION_WINDOW_EPOCHS=10`，前科按窗口衰减 |
| Low-8 | `lib.rs:244-253` | 当时确认 `RewardBalances` 链内无兑现路径，注释标注 needs confirmation；该历史结论已由 spec 34 的真实 reward pot + `claim_rewards` 取代（见 5h） |

新增 5 个回归测试；更新 `settle_epoch_rewards_updates_reputation` 断言。

### 2.6 dpos pallet（7 修复 + 3 跳过）

文件：`chain/pallets/dpos/src/**`、`chain/runtime/src/lib.rs`（测试）

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| Med-1 | `lib.rs:462-483,646-664` | 新增 `plan_election()` 统一路径，`run_election` 与 session 驱动不再分叉（key 过滤 + 同步 `PlannedDelegates`） |
| Med-2 | `lib.rs:710-731` | slash 时同步削减委托方的 `DelegatedStake`/`Delegations` |
| Med-3 | `lib.rs:405-408,611-627,742-744` | 候选移除时清理名下委托并资金入 unbonding 队列 |
| Med-4 | `lib.rs:432-452` | `withdraw_unbonded` 全量差额正常返回，不再卡死 |
| Low-6 | `lib.rs:585-586` | 块号 `saturating_add`（trait 导入于 pallet 模块内） |
| Low-8 | `lib.rs:308-325` | genesis 选举经 `SessionKeyRegistered` 过滤 |
| Low-10 | `election.rs:10-16` | 删除空操作 `.then(Ordering::Equal)` |
| Low-5/7/9 | — | 跳过：权重需 re-benchmark；LOW-7 已实现；平局规则改动有风险 |

### 2.7 runtime + node（5 修复 + 2 注释）

文件：`chain/runtime/src/lib.rs`、`chain/node/src/**`、`docs/*`、`.github/workflows/smoke.yml`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `chain_spec.rs` | 公共测试网创世密钥改从 `FLCHAIN_TESTNET_SUDO_SEED`/`FLCHAIN_TESTNET_VALIDATOR_SEEDS` 读取，`is_dev_seed_uri` 拒绝所有 `//` 派生，fail-closed；CI 注入一次性非 dev SURI |
| Med-2 | `lib.rs:578-585`、`chain_spec.rs` | 确认 ~1 轮/任务是有意保守上界并注释；测试网 `dpBudgetLimitMilli` 提至 300k |
| Med-3 | `lib.rs:318-326` | `MinWorkerBond` 1000→15000，期望惩罚 375 > 3×100，S8 威慑成立；同步 TOKENOMICS/FLPOW_SECURITY 文档 |
| Med-4 | `lib.rs:338,446` + task-registry | 运行时默认 `AllowUnpricedTasks`/`AllowUnattestedFinalize` 改严格；修复公共测试网 `allowUnpricedTasks` 无效补丁（task-registry 新增 `AllowUnpriced` 存储 + genesis 字段）；dev/local spec 显式 opt-in；`spec_version` 升 29 |
| Low-6 | `chain_spec.rs:21-23` | `tokenSymbol` FLC → CMP |
| Low-5 | `rpc.rs` | 注释说明 `transaction_payment` RPC 缺失（需新依赖） |
| Low-7 | `lib.rs` | 权重硬编码注释为 benchmark 债 |

### 2.8 fl 核心管线（16 修复 + 2 部分）

文件：`fl/flchain_fl/aggregator.py`、`worker.py`、`trainer.py`、`strategy.py`、`leader.py`、`settlement.py`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `aggregator.py:1553-1559` | finalize reveal 门限定为同组 (survivor, dropped) 对，跨分片 dropout 轮次可终结 |
| High-2 | `aggregator.py:1897-1913` | `group_of` 从注册分片推导，无 chunk 掉线者掩码正确取消 |
| High-3 | `strategy.py:374-435` | shape 不匹配抛 `ValueError`；缺失参数按在场 worker 重归一化 |
| High-4 | `worker.py:2527-2539,756-789` | daemon 用 `wait_for_round_sketch` 驱动 `reveal_vector_unmask` 提交掉线 reveal |
| Med-5 | `aggregator.py:1514-1598,1821+` | finalize 拆两段，重计算移到 `_finalize_lock` 锁外 |
| Med-6 | `settlement.py:320-336` | settle 按 epoch 收款人数分页直到全部结算 |
| Med-7 | `settlement.py:104-141,234-259` | `fail_on_missing_reveal` 区分"未到"与"无效"，迟到不投失败票 |
| Med-8 | `leader.py:489-493` | 仅 Finalized/Settled 时推进 round baseline，challenge 不推进 |
| Med-9 | `aggregator.py:631,2006-2015` | 加载/折叠前 `math.isfinite` 校验 |
| Med-10 | `trainer.py:172-184`、`worker.py:1501-1509` | 空 loader 快速失败，不记满 DP 预算 |
| Med-11 | `worker.py:300-389` | `missing DH unmask commitments` 拒绝时重取 peer keys 重试（≤3 次） |
| Med-12 | `aggregator.py:1721-1726`、`worker.py:925-940` | `limit=0` 钳制为单页大小 |
| Low-13 | `worker.py:947-985` | fetch_global_model 有界重试（max_restarts=5） |
| Low-14 | `strategy.py:357-358,437-443` | 空 results/空聚合抛 `ValueError` |
| Low-15 | `strategy.py:520-551` | 核实 chain client 无 `is_commitment_verified`，回退到结果自带 `verified` 标志（记录键控失配） |
| Low-16 | `aggregator.py:1834-1846`、`worker.py:1826-1835` | 两端加量化位数运行时守卫（跨进程一致性需 proto 字段，超出范围） |
| Low-17 | `aggregator.py:1341-1444` | 掉队轮次 `_v2_round_abort_seconds`（默认 600s）硬中止 |
| Low-18 | `aggregator.py:1078,1096-1101` | 已 finalize 轮拒绝迟到提交重建孤儿状态 |

### 2.9 fl 链上集成（19/19 修复）

文件：`fl/flchain_fl/chain_client.py`、`da_checkpoint.py`、`object_store.py`、`da_manifest.py`、`receipts.py`、`loss_eval.py`、`ops_report.py`、`_encoding.py`、`deployment.py`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `chain_client.py:816-838` | sudo 三分支：显式 sudo_uri / dev 告警回退 / 生产强制要求配置 |
| High-2 | `chain_client.py:3034-3060` | VRF proof 严格 32/64 字节校验，legacy 全零回退删除 |
| Med-1 | `chain_client.py:2341-2366` | 超时重试前回扫 64 块确认未入块，不确定即抛 |
| Med-2 | `da_checkpoint.py` | `validate()` 逐元素 `isfinite` + `to_canonical_json(allow_nan=False)` |
| Med-3 | `object_store.py:89-103` | 本地 put 改 tmp + fsync + `os.replace` |
| Med-4 | `chain_client.py:3015-3029` | `_normalize_hash32` 与 `_hash32_bytes` 统一 |
| Med-5 | `chain_client.py:2148-2184` | `verify_dp_vrf` 的 ImportError 单独抛错，其余记日志后 False |
| Med-6 | `loss_eval.py` | `_seeded_model_build` 快照恢复 CPU+CUDA RNG |
| Med-7 | `receipts.py` | `fcntl.flock` 跨进程锁 |
| Med-8 | `chain_client.py` | `_retry_rpc` 写路径仅重试传输类错误 |
| Low-1~9 | 各文件 | 连接锁、fallback 收窄、devnet 注释、0x 前缀统一、cid 校验、类型检查、env 读取时机、目录 fsync |

### 2.10 fl 加密/审计（15 修复 + 1 部分）

文件：`fl/flchain_fl/secure_agg.py`、`dp.py`、`vss_prover.py`、`verifier.py`、`transcript_audit.py`、`audit_committee.py`、`pott.py`、`pott_session.py`、`sketch.py`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `dp.py:83-110`、`vss_prover.py:615-625` | `seed=None` 抛错强制 M7 派生种子；`commit_and_prove` 校验种子恰 32 字节（审计侧 VRF 校验子项在 `dp_audit.py`，已标注） |
| High-2 | `vss_prover.py:149-177` | Fiat-Shamir challenge 每个 part 加 u64 长度前缀，与 Rust twin 一致 |
| High-3 | `transcript_audit.py:231-316` | check 0/1/2 全部捕获 `OverflowError` 归类 `FINDING_MALFORMED` |
| Med-4 | `vss_prover.py:537-541` | `shard_prime` 必须属于任务 CRT 素数集 |
| Med-5 | `audit_committee.py:319-337` | 先持久化 pending 再发 extrinsic；duplicate 捕获恢复 |
| Med-6 | `audit_committee.py:443-461` | 优先链上 `account_pubkey`，解析失败显式跳过而非猜测编码 |
| Med-7 | `audit_committee.py:272-285,410` | 无 auditor 时 abstain，`_evaluate` 兜底失败关闭 |
| Med-8 | `vss_prover.py:643-675` | 盲化随机数 64 → 256 位 |
| Med-9 | `transcript_audit.py:229,330` | PRF 批次用链上 `committed_records` 而非 reveal 自报 |
| Med-10 | `secure_agg.py:616-643` | dropped worker 注册不可变，异参数拒绝 |
| Low-11~16 | 各文件 | SimpleMasking 文档警示、X25519 低阶点防护、step-0 model_root 锚定、盐损坏阻止继续、sketch 病态防护、mismatch 独立维度 |

### 2.11 simulation（全部修复）

文件：`simulation/*.py`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `sim_privacy_budget.py` | `rdp_subsampled` 换完整 Mironov 整数阶二项式界、`rdp_to_dp` 补 `log(1-1/α)`，与 `dp.py` 数值逐格对齐 |
| High-2 | `sim_consensus.py` | 训练时间参数入 CLI，默认标定使 k 能自适应 |
| Med-3~9 | 各文件 | epochs/sigma 除零防护、DP 噪声对齐标准配方、拜占庭负贡献放行、奖励池上限、参数同步 slashing.rs |
| Low-10~16 | 各文件 | 多 seed + CI、worker 不足分支、负字节、`UNMASK_SHARE_PAYLOAD_BYTES`=41、实测进 CSV、空文件不覆盖 |

### 2.12 scripts（14/14 修复）

文件：`scripts/*.py`

| 严重度 | 位置 | 修复内容 |
|---|---|---|
| High-1 | `auditor_settle_loop.py:281-296` | 删除 sudo `kill_storage` hack，改用 `prune_audit_results` 正式路径，应急清理仅限非生产 |
| Med-1 | `auditor_settle_loop.py:96-146` | 生产强制 `_validate_signer_uri`，不再回退 `//Alice` |
| Med-2 | `fetch_mnist.py` | `.part` 原子下载 + 重试 + timeout + 损坏重下 |
| Med-3 | `dashboard.py` | 区块高度 `header.get("header", header)` 回退 |
| Med-4 | `validate_deployment_env.py` | 识别 `//` 派生键 |
| Med-5 | `leader_loop.py`/`verifier_loop.py`/`auditor_settle_loop.py` | 启动构建带重试，缺 env 给明确错误 |
| Low-1~8 | 各文件 | body 限流、nonce 竞态、路径穿越防护、Prometheus 转义、超时兜底、相对路径、裸异常捕获 |

---

## 3. 验证期发现并修复的问题

以下 5 个问题是修复代理引入的小回归，由验证（Python 测试 / Rust 编译）暴露后由主会话直接修复：

| # | 模块 | 问题 | 修复 |
|---|---|---|---|
| 1 | scripts/faucet.py | `_last_submit_nonce or -1` 对 0（首次转账）误判为未知，确认未提交的失败被当作"已提交"保留冷却 → 重试被误限流 | 改为 `if is not None else -1`（测试 `test_dispense_rolls_back_on_transfer_failure` 复现并验证） |
| 2 | dpos | `saturating_add` 的 `Saturating` trait 导入在 crate 顶层而非 `mod pallet` 内 → E0599 | 导入移至 pallet 模块内（与 aggregation/task-registry 模式一致） |
| 3 | chain_spec.rs | `map_err` 中 `&str.into()` 有多个 `Into` impl 歧义（`SafeString`）→ E0283 | 3 处 `.into()` 改 `.to_string()` |
| 4 | runtime 测试 | dpos 修复代理插入的 dummy session keys 用裸 `sp_core` 公钥 → 类型不匹配 | `aura`/`grandpa` 加 `.into()` 转 app 特定类型 |
| 5 | runtime 测试 | `runtime_wires_aggregation_pallet` 驱动空轮，被 aggregation MED-1 修复后返回 `OpeningsRequired` | 新增 `seed_legacy_commitment` 辅助，向 `FlPow::VerifiedCommitments` 插入最小 legacy V2Sketch commitment（+3 处类型/导入/存储路径修正） |

---

## 4. 验证结果

| 验证项 | 命令 | 结果 |
|---|---|---|
| Python 语法 | `python3 -m py_compile`（77 个改动文件） | ✅ 0 失败 |
| Python 全量测试 | `cd fl && .venv/bin/python -m pytest tests/` | ✅ 528 passed / 43 skipped / 0 failed |
| Rust 编译 | `cargo check --workspace` | ✅ 通过 |
| Rust 测试 | `cargo test --workspace` | ✅ 351 passed / 2 ignored / 0 failed |
| privacy 专项 | `cargo test -p flchain-privacy` | ✅ 23 passed / 0 failed |

测试同步：`fl/tests/` 中 8 个受行为变更影响的测试文件已由专门代理对齐新行为（DP 种子、32 字节 seed、`participant_root=mismatch`、PoTT step-0 锚定、verify_dp_vrf 抛错、sudo 要求、settle 分页等），全量套件跑绿。

---

## 5. 跳过 / 注释处理项（有充分理由）

| 模块 | 项 | 原因 |
|---|---|---|
| task-registry Low-7 / runtime Low-7 | extrinsic 权重硬编码、未挂 `WeightInfo` | 需专项 benchmark 生成 `SubstrateWeight`，非功能缺口；已注释 |
| runtime Low-5 | `transaction_payment` RPC 缺失 | 需新增 `pallet-transaction-payment-rpc` 依赖，已注释 |
| rewards Low-8 | `RewardBalances` 无兑现路径 | 历史跳过项：当时链内无 claim extrinsic；已由 spec 34 闭环。旧 `RewardBalances` 保留为不可兑现的冻结账本，新奖励经 sovereign pot 、延迟成熟和链上 claim 支付 |
| rewards Med-4 | 绑定 aggregator 可 grief-slash legacy V2.0 | 核实 aggregation 侧有 `AggregatorSlashReason` + `slash_leader` 独立惩罚；仅加归属约束注释 |
| aggregation Low-2 | seed grind 窗口 | 判定有界且固有（leader 同时控制 close_commits 时机），改会破坏与 Python twin 的 seed 一致性 |
| fl 加密/审计 High-1 子项 | 审计侧 VRF 校验 `local_entropy` | 需改 `dp_audit.py`（超出本组文件范围），已标注 |
| fl 核心 Low-15/16 | chain client 键控失配、跨进程量化位数一致性 | 最小可行修复 + 记录限制（跨进程一致性需 proto wire 字段） |
| dpos Low-5/9 | 权重计量、平局规则 | 需 re-benchmark / 改动有破坏现有断言风险 |
| fl 链上集成 Med-4 行为变化 | aggregator/worker 构造 client 时 sudo 要求 | 已在生产建议显式配置 `CHAIN_SUDO_URI`；dev 无害 |

---

## 5b. Codex PR 审查第二轮（2026-08-05）

PR #71 提交后 Codex 自动审查提出 4 条反馈，全部核实属实并已修复：

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `chain/node/src/chain_spec.rs` `is_dev_seed_uri` | 只按 `DEV_SEED_NAMES` 查名字，任意 `//<name>` 派生 SURI（如 `//ci-sudo-…`）都能通过；而 Substrate 把所有无助记词的 `//` SURI 视为公开 dev 短语派生 | 拒绝**所有** `//` 前缀 SURI；CI 改用合法 BIP39 助记词（`test…junk` 等） |
| 2 | P2 | `task-registry` `assign_task`/`auto_assign` | `assign_shards` 在 worker 并发上限耗尽时 `break` 返回部分分配，任务仍被标记 Assigned，未放置的分片永远无法训练/聚合 | 新增 `NotEnoughWorkers`；手动/自动分配均要求 `assignments.len() == num_shards`，否则保持 Pending |
| 3 | P2 | `aggregation` `RoundAlignment` | 单有界向量按 `MaxRoundParticipants`（64）计，多分片任务的 (shard, worker) 条目首个分片即填满，后续分片分数被 `try_push` 静默丢弃 | 新增 `MaxAlignmentEntriesPerEpoch`（64×16=1024），存储按该容量扩容 |
| 4 | P2 | `fl/flchain_fl/worker.py` DH 重试 | `"missing DH unmask commitments" in str(exc).lower()` needle 含大写 "DH"，与全小写 haystack 永不匹配，重试分支不触发 | needle 改小写 `"missing dh …"` |

验证：Python `pytest tests/` → 528 passed；Rust `cargo test --workspace` → 351 passed / 2 ignored。

---

## 5c. Codex PR 审查第三轮（2026-08-06，`@codex review` 触发复审）

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `fl/flchain_fl/chain_client.py` | HIGH-1 修复过严：生产模式构造客户端即强制要求 `CHAIN_SUDO_URI`，导致 leader/verifier/monitor 等从不做 Root 调用的客户端无法启动 | 改为**懒校验**：构造允许无 sudo_uri 通过，新增 `_require_sudo()`，仅当 `set_public_params`/`update_worker_record`/sudo 提交真正发起时才抛错要求配置 |
| 2 | P1 | `scripts/validate_deployment_env.py` | 生产校验中 `CHAIN_ALLOW_DEV_KEYS=1` 会抑制所有 `//` 派生键检查，绕过 fail-closed | 生产模式对 `CHAIN_ALLOW_DEV_KEYS=1` 本身判为 finding，且不再用它抑制 dev 键检查 |
| 3 | P2 | `chain/pallets/rewards/src/lib.rs:715,1005` | 首次结算/罚款时读原始 `ReputationScores` ValueQuery，新注册 worker（当时仅 Root `fund_account` 才初始化）读到 0 而非 DEFAULT | 改用 `reputation_of`：未初始化账户返回 DEFAULT 基数，已初始化仍读原始值（保留 HIGH-2 语义）；spec 34 已将 Root `fund_account` 改为保留 ABI 的退役墓碑 |

验证（本轮）：Python 定向测试 52 passed；全量 `pytest tests/` → 528 passed / 43 skipped；Rust `cargo test --workspace` → 351 passed / 2 ignored。

---

## 5d. Codex PR 审查第四轮（2026-08-06，第二次 `@codex review`）

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `fl/flchain_fl/audit_committee.py` | commit 在落链前持久化，瞬态 RPC 错误后 `_pending` 仍标记为已提交，下一 pass 直接 reveal 一个链上从未收到的投票（可被罚） | `PendingVote` 增加 `committed` 状态：仅当 extrinsic 已入块（或确定性 duplicate 证明已入块）才置 true；未提交的 pending 下一 pass 重试 commit 而非 reveal |
| 2 | P1 | `task-registry` `auto_assign_epoch_tasks` | LOW-11 限制 `epoch <= current`，而默认部署流程在链 epoch 0 时创建 epoch-1 任务，签名 assign 被 `EpochNotCurrent` 拒绝 | 放宽为 `epoch <= current + 1`（saturating_add），保留对任意远未来 epoch 的封堵 |
| 3 | P1 | `task-registry` `complete_task` | 完成时删除 `TaskRewardEscrow` 账本但不 unreserve/burn，创建者保留资金永久滞留 | 当时改为燃烧剩余 escrow；该历史设计已被 spec 34 取代：已抽取资金进入 reward pot，未抽取 escrow 在完成时按精确金额 unreserve 退还，账本/保留金不一致则事务回滚 |
| 4 | P2 | `rewards` `v2_sketch_slash_reason`/结算 | LOW-5 把 tracker overflow（诚实 worker 单 epoch 参与 >16 个 V2 任务）当作 `MissingSketchOpening` slash | 结算循环把 overflow 单独处理为**排除贡献不结算、不惩罚**；`v2_sketch_slash_reason` 仅处理已跟踪任务的 round-finalized 门 |

验证（本轮）：Python 定向 60 passed；全量 `pytest tests/` → 528 passed / 43 skipped；Rust `cargo test --workspace` → 351 passed / 2 ignored。

---

## 5e. Codex PR 审查第五轮（2026-08-06，第三次 `@codex review`）

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `aggregation` `RoundAlignment` | MED-3 把存储条目从 `(AccountId, i32)` 改为 `(ShardIndex, AccountId, i32)`，spec-28→29 升级时旧字节按新类型解码即错 | 新增 `#[pallet::storage_version]` + `on_runtime_upgrade` 迁移：版本 1 清空 `RoundAlignment`（每 epoch 的临时分数数据，可安全丢弃） |
| 2 | P1 | `dpos` `clear_delegations_for` | 热门候选注销/slash 时全局扫描所有委托，在固定权重下做无界写+unbond 工作（DoS） | 新增 `MaxDelegationsPerCleanup`（64）有界处理 + `DelegationCleanupPending` 标记 + permissionless `crank_delegation_cleanup` 续跑 |
| 3 | P2 | `task-registry` `ActiveTaskCount` | 新计数器 ValueQuery 升级后从 0 起，不反映已有任务，创建门槛被绕过 | `on_runtime_upgrade` 迁移：遍历 `Tasks` 统计非 Completed 任务初始化计数器 |
| 4 | P2 | `dpos` `slash_offender` | slash 基数不含外发委托，但新代码按比例削减委托账本 → 被减的委托资金实际未被 slash，账目滞留 | 把 offender 外发委托金额纳入 `slashable` 基数，使 `slash_reserved` 与实际账本削减一致 |
| 5 | P2 | `fl/flchain_fl/object_store.py` | 并发写同一 key 共用 `<name>.tmp`，一个 `os.replace` 删掉另一个写者的临时文件 | 临时文件名加 `pid + monotonic_ns` 唯一后缀 |

验证（本轮）：Python 定向 60 passed；全量 `pytest tests/` → 528 passed / 43 skipped；Rust `cargo test --workspace` → 351 passed / 2 ignored。

---

## 5f. Codex PR 审查第六轮（2026-08-07，对第四轮修复的精化）

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `dpos` `clear_delegations_for` | 上轮修复只限"匹配数"未限"扫描条目数"——候选匹配少或靠后时仍全表扫描，权重无界 | 改为按**扫描条目数**限界（`MaxDelegationsPerCleanup` 即每次扫描上限），断点置 pending 标记续跑 |
| 2 | P1 | `dpos` `DelegationCleanupPending` | 待清理标记是单值：候选 A 未清完、B 又离开时 `put` 覆盖 A，A 残留委托失去清理路径 | 改为**有界队列**（`MaxPendingCleanupCandidates`=16，BoundedVec），crank 逐头处理 |
| 3 | P1 | `aggregation` 迁移权重 | 迁移删除全部 `RoundAlignment` key 却只报 10000 权重，低估工作 | 先 `iter().count()` 统计 key 数，按 `count × per_key`（`DbWeight`）计权重 |
| 4 | P1 | `task-registry` 迁移权重 | 迁移扫描全部 `Tasks` 却只按 active 数计权重（1 万条已完成任务报 0） | 改为按**扫描的全部记录数**计权重 |

验证（本轮）：Rust `cargo test --workspace` → 351 passed / 2 ignored（首次遇 rustc ICE 增量缓存偶发，禁用增量后通过）；Python 无改动，仍 528 passed。

---

## 5g. Codex PR 审查第七轮（2026-08-07，对第五轮修复的精化）

| # | 严重度 | 位置 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P1 | `dpos` genesis | runtime 构建顺序 Dpos 在 Session 前，genesis 时 `NextKeys` 未填充，`SessionKeyRegistered` 过滤会拒绝所有候选并写空 `ActiveDelegates` | genesis 不再应用该过滤（Session genesis 作为 SessionManager 调 `plan_election` 时 key 已就绪会正确覆盖），注释说明顺序 |
| 2 | P1 | `dpos` 清理游标 | 每轮 crank 都从头扫描 `Delegations`，候选委托靠后时 `more` 恒真 → 活锁 | 存储改为 `(candidate, cursor)` 队列，用 `blake2_128_concat` 原始键 + `iter_from` 从上次位置续扫 |
| 3 | P2 | `dpos` 清理队列满 | 16 个候选已排队时新候选 `try_push` 失败被丢弃，其候选已移除 → 委托无清理路径 | `clear_delegations_for` 返回 Result，`unregister_candidate` 在队列满时返回 `CleanupQueueFull` 拒绝注销（回滚） |
| 4 | P2 | `task-registry` 迁移 | 迁移只初始化 `ActiveTaskCount`，`CurrentEpoch` 仍是 0，签名 auto-assign 卡到下次 session | 新增 `EpochProvider: Get<u32>` 关联类型（runtime 接 dpos `current_epoch()`），迁移时一并初始化 `CurrentEpoch` |

验证（本轮）：Rust `cargo test --workspace` → 351 passed / 2 ignored；Python 无改动，仍 528 passed。

---

## 5h. FL-003 奖励资金闭环（2026-08-25，spec 34）

| # | 位置 | 旧问题 | 当前实现 |
|---|---|---|---|
| 1 | `task-registry` 奖励抽取 | creator reserve 被 burn，但 rewards 只增加内部 IOU | 通过负不平衡量将实际抽取的 reserve 直接 resolve 到 `PalletId(*b"fl/rewar")` sovereign pot；仅实际到账金额进入 epoch pool/减少 task escrow |
| 2 | `rewards` 结算与成熟 | 结算直接记 `RewardBalances`，无可支付性与有界成熟路径 | 审计/挑战终局后进入有序 `PendingRewards`；spec 34 延迟 1 块，`mature_rewards(max_items)` 由任意签名账户或 Root 有界推进持久游标 |
| 3 | 链上兑现 | `RewardBalances` 没有 claim | `claim_rewards(amount)` 只允许 beneficiary 签名，支持部分领取，从 pot 转出真实 free balance；零额、超额、重复领取或转账失败都不会产生新价值 |
| 4 | 奖励 slash/剩余 | 只改 IOU 或丢弃剩余无法证明资金守恒 | slash 在 effective pending + claimable 总额上只计算一次，优先减 pending，同额 burn pot backing；`PendingSlashDebt` 防止成熟时复活；epoch residue 显式 burn |
| 5 | task 完成 | 剩余 escrow 被静默滞留/燃烧，或在已接纳工作未排空时提前退款 | creator/Root 先用 call 18 发起完成请求并立即关闭新 commitment；该请求与 Aggregation 对 committed/already-live shards 的有界 barrier snapshot 同一事务，失败则请求回滚。FlPow `VerifiedV2CommitmentShards` 提供轻量 shard 集，Aggregation 写 `CompletionDrainPendingShards` / `CompletionDrainStatus`，`PendingSelectionsByTask` 与 Rewards `UnsettledRewardEpochsByTask` 补齐 task-local guard；call 18 权重按 `MaxAssignmentsPerTask` 计入 observer scan。固定等待 1,400 blocks 后，任意 signer/Root 仅可在 aggregation + delayed/open audit/challenge + reward 状态全部排空后调用 call 4 完成；缺失 snapshot 按未排空处理，缺失 terminal marker 不记 worker FAIL；成功后 observer 清理 snapshot；退款目标固定为存储的 creator，保留金与账本不一致则事务回滚 |
| 6 | Root/legacy/升级 | Root 可生成无 backing 的 IOU，旧状态无法安全解释 | call 0 保留 ABI：Root 返回 `LegacyRewardFundingRetired`，signed 仍为 `BadOrigin`；旧 `RewardBalances` 冻结且不可 claim；无存储迁移，测试网 reset；`spec_version=34`、`FL_PROTOCOL_VERSION=3` |
| 7 | 同 creator 多 task | 全部任务共享同一 `TASK_RESERVE_ID`，损坏的单 task 账本可能误取 sibling reserve | 新增 `CreatorRewardEscrowTotal`；create/draw/complete 保持或要求 named reserve 等于该 creator 全部 live task ledger 之和，单 task 不一致时 fail closed |
| 8 | epoch backing/rollout | 仅做全局 pot 偿付检查时，旧 epoch pool 可借另一 epoch 新资金，或与同 epoch 新 draw 混合后结算 | 新增 `BackedEpochRewardPool`；每次 spec-34 draw 同步增加，结算分配/残余 burn 同步扣减并清理；settlement 开始要求逐 epoch 精确相等，否则 `EpochRewardPoolBackingMismatch`。意外 live upgrade 安全拒绝但无法自动排空，必须 reset/rollback 或另行审计迁移 |

可监控的核心不变式为
`reward_pot_free_balance >= TotalEpochPoolLiability + TotalRewardLiability`。
并且每个 epoch 必须满足
`EpochRewardPool[e] == BackedEpochRewardPool[e]`，每个 creator 必须满足
`named TASK_RESERVE_ID == CreatorRewardEscrowTotal[creator]`。全局后者覆盖
effective pending 与 claimable；运维需同时推进 completion、settlement
和 maturity，但任一 crank 停滞都只是活性问题，不得绕过审计最终性、
跨 pallet drain 或 mint 支付。

多 shard 关停时 snapshot 只向 `EpochActiveShards` 做 union，不删除历史
carry；否则一个已提交 shard 可能单独满足 barrier。纯 carry、无已接纳
commitment/live round 的 sibling 不进入 `CompletionDrainPendingShards`，
也不能在关停后开新 round。有限 pending frontier 排空但 barrier 未完成
时，缓存 terminal failure，Rewards abstain 且不归责 worker。

Spec-34 无迁移 reset 清单还必须显式清空
`TaskCompletionRequests`、`CompletionDrainStatus`、
`CompletionDrainPendingShards`、`VerifiedV2CommitmentShards`、
`PendingSelectionsByTask` 与 `UnsettledRewardEpochsByTask`。意外 live
upgrade 若出现 request 但无 Aggregation snapshot，完成路径 fail closed；
不能手工补零或把未知状态当作终局。

---

## 6. 待办建议

1. **专项权重 benchmark**：为 task-registry（及 dpos）生成 `SubstrateWeight` 并接线 runtime。
2. **RPC 完善**：`transaction_payment` 费用估算 RPC（需新依赖）。
3. ~~**`RewardBalances` 兑现路径**~~：已于 spec 34 完成。旧账本不可兑现，新奖励由 sovereign pot 支撑，经延迟成熟后使用链上 `claim_rewards`。
4. **跨进程量化位数一致性**：在 proto wire 上增加 `v2_quantization_bits` 字段做强制校验。
5. **`dp_audit.py` 审计侧 VRF 校验**：补 `local_entropy` 来源的链上 VRF 验证。
6. **完整链上验证**：本明细的 Rust 改动已通过 `cargo check` + `cargo test`；如需最终确认可跑 `cargo build --release`（耗时较长）。

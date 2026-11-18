# 双 RTX 3090 实机验收结果 — 2026-11-12

结论：20/20 判据通过（QUALIFICATION_PASSED）；证据已取回并校验，实例已删除。通用 GPU 收费准入仍为 false。

## 环境与时间

- Vast Nevada, US；offer 53433772，machine 68322，instance 60322383。
- 两张真实 NVIDIA GeForce RTX 3090，各 24576 MiB；不同 GPU UUID，详见 nvidia-smi.csv。
- Linux x86-64，PyTorch 2.10.0+cu126，Transformers 4.57.6，FP32/eager。
- 两卡通过同一 NUMA 节点的 PCIe 桥互联（topology=NODE），未使用 NVLink。
- 创建：2026-11-12 07:09:15 UTC（芝加哥 01:09:15）。
- 固定 90 分钟截止：08:39:15 UTC（芝加哥 02:39:15）。
- 07:21:23 UTC：证据收据校验后提前请求删除；07:21:39 UTC 看门狗确认消失；07:21:49 UTC 独立 API 查询确认账户实例列表为空。
- 主看门狗正常退出；备用截止删除进程及其 caffeinate 子进程已停止。

## 实机结果

| 模型 / 双卡模式 | 正常 50 步参考重执行 | 20→50 恢复 | 49 步伪报 50 | 杀 rank 1 后清理 | 故障 checkpoint 恢复 |
|---|---|---|---|---|---|
| GPT2 / DDP | MATCH | MATCH | MISMATCH（预期拒绝） | 无存活子进程 | MATCH |
| GPT2 / FSDP | MATCH | MATCH | MISMATCH（预期拒绝） | 无存活子进程 | MATCH |
| Llama / DDP | MATCH | MATCH | MISMATCH（预期拒绝） | 无存活子进程 | MATCH |
| Llama / FSDP | MATCH | MATCH | MISMATCH（预期拒绝） | 无存活子进程 | MATCH |

比较完整模型、优化器、每 rank RNG/loss 和 rank 报告，rtol=1e-5、atol=1e-6 未变。
伪报测试同时伪造步数、Adam 计数和文件哈希，仍被数值状态比较拒绝。
最终进程清理检查：训练 PID 列表为空，nvidia-smi GPU compute process 列表为空。

## 证据完整性

- 原部署包 SHA256：0144549d1db96fb6a36b87cb7291c509078aadacc854f1c17ed10478de6869e0。
- 源码基准：7abe17e99f172ce7097e0de8983a12d827eab693；包内逐文件 SHA256 固定验收脚本。
- evidence.tar.gz：595,526,586 字节（约 568 MiB），包含模型夹具、原始 checkpoint、每 rank 状态、完整日志和结果。
- 远端归档与本地归档 SHA256 一致：`d114d2982ad79971240a5451ae3f60bad78e62f382d16bdfb4bc4bd256a16678`。
- 本地进一步流式复核了 595 个文件的哈希、104 份 snapshot manifest、24 组 result artifacts，全部一致。
- 直接阅读：qualification.json、campaign.supervisor.json、final-process-cleanup.json。
- 完整归档：evidence.tar.gz（大归档保留在控制机，未提交 Git）；下载收据：archive-receipt.json；删除记录：guard.jsonl、release-check.json。

## 费用

整机两卡基础费 $0.4800/小时，40 GB 存储约 $0.0111/小时，合计 $0.491111/小时。
首轮按 90 分钟租赁、15 分钟删除重试、12 GB 下载、2 GB 上传、$0.50 费用余量预估 $1.4324，预算上限 $3。
平台余额差额约 $0.102563（查询时快照，非最终账单承诺）。
当前该实例账单显示 GPU $0.079、存储 $0.002、下载 $0.019、上传 $0.002（显示值有舍入，账单可能延迟补记）。
没有充值，没有创建额外卷或其他机器；实例已不存在，不再继续租赁计费。

## 修正与边界

租赁镜像缺少 venv：仅在租赁 Linux 安装 python3.12-venv 后继续。所有 Python 依赖用预编译 wheel。
控制端改用 console.vast.ai 的认证 API，以避免跨域跳转丢失 Authorization；收集工具支持明确 SSH identity 与 known_hosts。
看门狗遭遇过间歇 API 错误后恢复；另启用固定实例 ID 的截止删除备用进程，最终未到截止即提前释放。
训练代码无需修正，原 13M CUDA 基线、原核验模块、train.txt 和核验容差均未修改，没有在 Mac 编译 Rust。

这是单机双 GPU 上 GPT2/Llama 微型模型的 DDP/FSDP 功能资格验收；不是 7B/70B 容量验证、混合精度、多机 NCCL 或恶意 worker 安全证明。
参考重执行使用同一实现的新进程，不是独立实现。公共 GPU 通用核验/收费准入仍关闭；此次没有发放签名收费收据或做链上结算。
本文件记录实机当时结果；后续脚本整理提交及远程 CI 是独立验证层，不改变本次实机源码哈希。

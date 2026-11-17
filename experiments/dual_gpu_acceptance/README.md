# 双 GPU 首轮验收部署包

工具默认状态：GPU NOT_RUN。2026-11-12 一次双 RTX 3090 实机验收已通过 20/20，证据见 ../../docs/evidence/dual-gpu-2026-11-12/README.md；机器已删除。新运行仍需独立记录结果，历史通过不自动赋予新包资格。
本包不修改原 13M CUDA 基线、不修改 RTOL=1e-5 / ATOL=1e-6，也不启用通用 GPU 收费资格。
这是单台 Linux x86-64 上两张真实 CUDA GPU 的验收，不是两台服务器验收。

## 首轮范围与通过标准

固定 PyTorch 2.10.0 + CUDA 12.6、Transformers 4.57.6、FP32、eager attention。
在机器本地生成 GPT2、Llama 两种微型随机初始化模型，无需下载模型或上传私人数据。
两种模型均为 width=128、heads=4、layers=2、vocab=256；Llama intermediate=512。
context=16、每 rank batch=2、steps=50、learning_rate=0.001、max_grad_norm=1.0、seed=42。
这些是新的通用模型测试夹具，不是改写原 13M 基线；全部 checkpoint 和优化器状态需能装入主机内存。

每种模型分别运行 DDP/NCCL 与 FSDP，共 4 组、20 个判据：

1. 正常 50 步和从固定初始模型重新启动的独立进程参考训练完整匹配。
2. 第 20 步保存退出，恢复到 50 步，模型、优化器、每 rank RNG/loss 和报告完整匹配。
3. 实际只训练 49 步，再伪造步数、Adam 计数、manifest 和结果哈希，仍必须 MISMATCH。
4. 第一个 checkpoint 发布后 SIGKILL rank 1：非零退出、无成功结果、无存活子进程。
5. 从故障前 checkpoint 恢复到 50 步，与连续参考训练匹配。

比较调用现有公开 compare/completed_snapshot 工具，不改容差。全量状态和 rank 报告都检查。
任何错误、超时、硬件不合格或缺少用例，结果均不能升级为通过。
参考训练使用同一实现的全新进程，不构成独立实现的正确性证明。
即使 QUALIFICATION_PASSED，paid_eligible 仍为 false；签名收据、链上结算、7B/70B 容量和混合精度不在本次微型资格验收范围内。
公共通用核验器对未验收 CUDA/FSDP 保持 INCONCLUSIVE。

## 机器与预算

两张同型号 RTX 3090 或 RTX 4090（每卡 24 GB），Linux x86-64，至少 32 GiB 主机 RAM，40 GB 存储。
CPU 必须 x86-64；预检检查真实 CUDA/NCCL、两张可见 GPU、型号、显存、可用内存和磁盘，并保存 nvidia-smi 拓扑。
选择支持 SSH 的 Ubuntu 22.04/24.04 镜像，预装 Python 3.12、venv、bash、tar、sha256sum 和 NVIDIA 驱动；包不安装内核驱动。
主机 CUDA 支持 >=12.6；没有 GPU 就明确失败，不回退 CPU。

`quote.py` 仅 GET 查询现货，不租赁或预订。报价最多有效 15 分钟。
`budget.py` 重算整台两卡机器 +40 GB 存储的每小时价格，拒绝超过 $1/小时。
首轮最长租期 90 分钟，训练提前 5 分钟终止以保存证据；预算还预留 15 分钟删除重试。
预算公式：1.75 × 整机小时价 + 12 GB 下载 + 2 GB 上传 + $0.50 费用余量，必须 <= $3。
不包含购买平台最低充值额，充值余额不是本轮实际消耗。开机前需确认账户税费/附加费可被余量覆盖。
若平台账单估计、流量或附加费超出预留，应提前结束，不能只靠训练进程退出控制账单。

**停止训练或在容器内 shutdown 不等于停止计费。** 外部 `guard.py` 必须在控制机持续运行：
固定实例 ID + 唯一 label + 双卡校验，截止时 DELETE 该实例并继续 GET 确认消失。
证据归档已在本地校验成功时可提前删除。删除会清除租赁磁盘；90 分钟硬截止优先于等待证据。
看门狗默认只输出离线计划，只有 `--arm` 才执行删除。它没有任何创建、启动或租赁接口。
API/控制机断网可能妨碍删除，不能宣称绝对账单硬上限；须保持控制机唤醒、监视 journal，并保留平台控制台删除手段。
控制机可使用 Mac，只运行 Python/SSH，不编译 Rust。

## 未来开机后的执行步骤（本次不要执行开机）

0. 在未租赁时，先准备控制机 Python + requests，测试只读报价：

```bash
python experiments/dual_gpu_acceptance/quote.py /absolute/new-quote-directory
python experiments/dual_gpu_acceptance/guard.py --quote /absolute/new-quote-directory/offer-ID.json
```

1. 之后明确开始租赁时，重新核价，选择与 quote 对应的双卡整机，40 GB 存储及唯一 label。
   记录实例 ID、实际 provider start_date（转换为 UTC ISO8601）、创建时刻 +5400 秒的绝对 deadline。
   本包不提供自动创建命令；先准备好控制机看门狗再开机，创建后五分钟内 arm，不重置时钟。
   平台 API key 只留控制机 VAST_API_KEY 环境变量，不上传租赁机器，也不写入归档。

```bash
python experiments/dual_gpu_acceptance/guard.py \
  --quote /absolute/fresh-quotes/offer-ID.json --arm \
  --instance-id INSTANCE_ID --label UNIQUE_LABEL \
  --created-at PROVIDER_CREATION_ISO8601 \
  --evidence-receipt /absolute/collected/receipt.json \
  --journal /absolute/new-guard.jsonl
```

看门狗单独持续运行并监视输出文件；不要关闭该进程。它还会用 API start_date 收紧截止时间。
创建失败或机器安装失败也要删除，不等待训练成功。

2. SSH 上传并解包本包，先比对旁边的 SHA256，再校验源码。将 `DEADLINE_EPOCH` 设为上述固定时刻。
   下列在租赁 Linux 上运行，不能在 Mac 执行 bootstrap：

```bash
sha256sum -c dual-gpu-acceptance.tar.gz.sha256
tar -xzf dual-gpu-acceptance.tar.gz
cd dual-gpu-acceptance
python3 experiments/dual_gpu_acceptance/verify_bundle.py
timeout 900 bash experiments/dual_gpu_acceptance/bootstrap.sh
mkdir /workspace/acceptance-evidence
cp runtime-freeze.txt MANIFEST.json /workspace/acceptance-evidence/
.gpu-venv/bin/python experiments/dual_gpu_acceptance/run_remote.py \
  --output /workspace/acceptance-evidence/campaign --deadline-epoch "$DEADLINE_EPOCH"
```

bootstrap 仅装预编译 wheel；不会编译 Rust。依赖无法安装则停止，不能悄悄升级版本。
stdout/stderr、manifest、rank 输出、所有 checkpoint 和故障日志保留在 evidence 目录及 campaign 子目录。
训练失败后也收集证据；先停止写入，再归档。首次 SSH 应通过可信渠道核实 host key，不关闭验证。

3. 控制机执行收集（remote-root 必须是包含 campaign 及 supervisor 文件的父目录）：

```bash
python experiments/dual_gpu_acceptance/collect.py \
  --ssh USER@HOST --port PORT --remote-root /workspace/acceptance-evidence \
  --instance-id INSTANCE_ID --output /absolute/collected
```

远端/本地归档 SHA256 一致才发布 receipt.json。看门狗读取该文件后删除实例。
最终检查 guard journal 出现 absence_verified，并在平台确认无该实例/残留收费资源。
保留本地 evidence.tar.gz、receipt.json、quote、guard journal 和实际账单记录。

## 本地无 GPU 自检与打包

```bash
PYTHONPATH=fl:experiments/dual_gpu_acceptance python -m pytest experiments/dual_gpu_acceptance/test_acceptance.py -q
python experiments/dual_gpu_acceptance/qualification.py --plan
python experiments/dual_gpu_acceptance/build_bundle.py /absolute/new-bundle.tar.gz
```

自检包含 CPU 真训练/恢复/伪报拒绝、费用边界、实例身份和证据绑定、模拟截止删除和源码篡改检测。
这些不是 GPU/NCCL、真实供应商删除或实机费用上限验证。最终包的 MANIFEST.json 记录源码基准提交及每个文件 SHA256；新增脚本以文件哈希固定。
Python wheel 从官方索引安装，直接依赖版本固定，传递依赖实际版本在 runtime-freeze.txt 记录。

参考：[PyTorch 历史版本](https://pytorch.org/get-started/previous-versions/)、[Vast API](https://vast.ai/developers/api)。

# CPU 双节点资源请求草稿

状态：已准备，未向学校或其他人发送，未提交 NetID 表单，未申请或购买任何资源。
填写实际账户资格和获批条件后再提交。以下配额是请求建议，不是现有授权。

## 可粘贴的英文说明

Subject: Short CPU allocation for a reproducible training-audit experiment

I am preparing a small independent research experiment on sampled re-execution
of machine-learning training steps. The experiment uses a small CNN and the
repository's deterministic synthetic fixture. It measures numerical replay
error, detection of predefined inconsistent trajectories, inconclusive outcomes,
and the cost of generating, retaining and checking audit evidence.

I have completed a 20-round local pilot using a native arm64 CPU environment,
Python 3.13.5 and PyTorch 2.10.0. Each round trains 50 steps, retains the entire
trajectory, and audits three selected steps. The pilot averaged 13.89 seconds
per complete local trial, with a maximum process RSS of approximately 1.82 GB
and approximately 315 MB of temporary full-state storage per round. These are
measurements from my laptop, not predictions for campus hardware. The pilot
does not establish cross-host numerical compatibility.

Could you advise whether an independent student project is eligible, whether
faculty sponsorship is required, and whether two demonstrably distinct physical
compute nodes can be allocated for short batch jobs? The two nodes would need
the same CPU architecture and one fixed, supported execution environment. I
would first run a small compatibility pilot before requesting a larger sample.

An initial request would be one CPU core and 4 GiB RAM per node, with short
30-minute batch jobs and a bounded scratch allocation. Seven-verifier full
participant CPU cost extrapolated from the local pilot for 400 calibration
plus 300 exploratory rounds is approximately 4.2 CPU hours in one direction,
including a 30% margin. This is a lower planning estimate based on separately
timed stages; it excludes real network/chain operations, retries and some
experiment bookkeeping. Two directions would approximately double it. I would
revise the request using the first on-cluster measurements.

The selected compressed evidence was approximately 8.92 MB per round in the
pilot. Keeping 700 such rounds would require about 6.24 GB per direction,
before backups and logs; complete temporary states would be processed
sequentially rather than all retained. Is approximately 20 GB of bounded
scratch storage a suitable initial allocation for two directions, or should
I use smaller transferred batches?

Please confirm container/Apptainer support, approved image distribution,
node-allocation guarantees, permitted authenticated data transfer, and storage
retention rules. No GPU, restricted personal dataset or persistent blockchain
service is needed on the campus system. Any development-chain checks would
remain on my own machine.

The intended deliverable is a reproducible configuration, controlled raw
evidence, a public aggregate report and a documented continue/pause decision.
I would appreciate guidance on the appropriate resource and support process.

## 提交前需要补齐

- 真实申请人、学籍/项目归属、联系方式及是否需要导师背书。
- 两个节点物理分离的可确认依据；两个进程、容器或虚拟机 ID 不够。
- 获准镜像与传输方式。当前 L0 没有 image digest；两节点正式运行前必须锁定。
- 先关闭/收窄本轮发现的审计绑定缺口，再扩大到 400/300 轮；不先消耗大配额。
- 实际节点的 5–20 轮耗时、内存和压缩比。上述硬件请求可据此缩减或修订。

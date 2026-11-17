import math, importlib.util, sys
spec = importlib.util.spec_from_file_location("base", sys.argv[1]); base = importlib.util.module_from_spec(spec)
src = open(sys.argv[1]).read().split("for name, loss in")[0]; exec(src, base.__dict__)
P, R = base.P, base.R
def collateral(C):
    return math.ceil(300 * max(C * 10_000, R * (10_000 - 2_500)) / (100 * 2_500))
for name, loss in [("separate epochs", base.loss_unmerged), ("same epoch number, merged", base.loss_merged)]:
    for C in (0, 125, 1_000):
        K = collateral(C)
        worst = max(max(base.ev(n, C, lambda s, L=loss, K=K: L(s) + s * K)) for n in range(1, 1001))
        print(f"{name:26s} C={C:5d} K={K:5d}: best cheating advantage over N<=1000 = {worst:.2f}")

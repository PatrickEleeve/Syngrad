import math
B, P, R = 15_000, 0.25, 100
def f(j):  # j-th slash in the escalation window
    return min(0.10 + 0.025 * j, 0.80)
def loss_unmerged(s):
    keep = 1.0
    for j in range(s):
        keep *= 1 - f(j)
    return B * (1 - keep)
def loss_merged(s):
    return B * f(0) if s else 0.0
def ev(K, C, loss):
    adv_vs_honest = adv_vs_abstain = 0.0
    for s in range(K + 1):
        p = math.comb(K, s) * P**s * (1 - P)**(K - s)
        L = loss(s)
        adv_vs_honest += p * (K * C - s * R - L)
        adv_vs_abstain += p * ((K - s) * R - L)
    return adv_vs_honest, adv_vs_abstain
for name, loss in [("separate epochs", loss_unmerged), ("same epoch number, merged", loss_merged)]:
    for C in (0, 125):
        first = next((K for K in range(1, 2000) if max(ev(K, C, loss)) > 0), None)
        print(f"{name:26s} C={C:3d}: cheating first pays at K={first}")

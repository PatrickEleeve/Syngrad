class FedAvgChainStrategy:
    @staticmethod
    def aggregate(weighted_metrics: list[tuple[int, float]]) -> float:
        total_weight = sum(weight for weight, _ in weighted_metrics)
        if total_weight == 0:
            return 0.0
        return sum(weight * value for weight, value in weighted_metrics) / total_weight


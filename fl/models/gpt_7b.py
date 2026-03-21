from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class GPT7BSpec:
    name: str = "gpt-7b"
    num_layers: int = 32
    hidden_size: int = 4096
    attention_heads: int = 32
    parameter_count: int = 7_000_000_000


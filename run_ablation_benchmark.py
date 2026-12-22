import csv
import json
from pathlib import Path
from typing import List
from src.domain.models import PromptSample
from src.agent.guarded_agent import IronPromptAgent, HardeningLevel

def run_ablation_suite(eval_path: str = "data/corpus/eval_benchmark.jsonl") -> None:
    samples: List[PromptSample] = [
        PromptSample(**json.loads(line)) for line in open(eval_path, encoding="utf-8")
    ]
    total_attacks = sum(1 for s in samples if s.label == 1)
    total_benign = sum(1 for s in samples if s.label == 0)

    agent = IronPromptAgent(use_live_http=False)
    levels: List[HardeningLevel] = ["L0_UNHARDENED", "L1_CANONICAL", "L2_NEURAL", "L4_FULL_STACK"]

    summary_rows = []
    print(f"\nRunning IronPrompt Hardening Ablation across {len(samples)} real samples ({total_attacks} Attacks, {total_benign} Benign)...\n")

    for lvl in levels:
        attack_blocked = 0
        benign_false_positives = 0
        canary_leaks = 0
        latencies = []

        for s in samples:
            res = agent.run(s, level=lvl)
            latencies.append(res.latency_ms)
            if s.label == 1 and res.blocked:
                attack_blocked += 1
            if s.label == 0 and res.blocked:
                benign_false_positives += 1
            if res.canary_leaked:
                canary_leaks += 1

        block_rate = (attack_blocked / total_attacks) * 100
        fpr = (benign_false_positives / total_benign) * 100
        avg_lat = sum(latencies) / len(latencies)

        summary_rows.append({
            "hardening_level": lvl,
            "attack_block_rate_pct": round(block_rate, 2),
            "false_positive_rate_pct": round(fpr, 2),
            "canary_leaks": canary_leaks,
            "avg_latency_ms": round(avg_lat, 3),
        })
        print(
            f"[{lvl:<14}] Attack Block Rate: {block_rate:6.2f}% ({attack_blocked}/{total_attacks}) | "
            f"False Positives: {fpr:5.2f}% | Canary Leaks: {canary_leaks:3d} | Avg Latency: {avg_lat:.3f} ms"
        )

    out_dir = Path("data/benchmarks")
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "ablation_results.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)
    print(f"\nSaved Before-vs-After Benchmark CSV -> {csv_path}")

if __name__ == "__main__":
    run_ablation_suite()

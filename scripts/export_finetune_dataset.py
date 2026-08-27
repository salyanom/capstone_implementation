"""Generate offline fine-tuning dataset (dry run)."""

import argparse
import json
import os
import sys

# Ensure root directory is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.datasets.pipeline import OfflineDatasetPipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Export offline fine-tuning datasets.")
    parser.add_argument("--output", default="data/finetune_export", help="Output directory")
    parser.add_argument("--limit-juliet", type=int, default=100, help="Limit Juliet records")
    parser.add_argument("--limit-primevul", type=int, default=100, help="Limit PrimeVul records")
    parser.add_argument("--limit-bigvul", type=int, default=100, help="Limit BigVul records")
    parser.add_argument("--limit-devign", type=int, default=100, help="Limit Devign records")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for splitting")
    
    args = parser.parse_args()
    
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_dir = os.path.join(root_dir, args.output)
    
    limits = {
        "Juliet": args.limit_juliet,
        "PrimeVul": args.limit_primevul,
        "BigVul": args.limit_bigvul,
        "Devign": args.limit_devign,
    }
    
    pipeline = OfflineDatasetPipeline(root_dir=root_dir, output_dir=output_dir, seed=args.seed)
    pipeline.generate(limits=limits)
    
    # Print out report as requested
    man = pipeline.manifest
    print("\n" + "="*40)
    print(" DRY RUN DATASET EXPORT REPORT")
    print("="*40)
    print(f"Total Loaded:    {man.records_loaded}")
    print(f"Rejected:        {man.records_rejected}")
    print(f"Warned:          {man.records_warned}")
    print(f"Duplicates:      {man.duplicates_removed}")
    print("-" * 40)
    print("Split Counts (Examples generated):")
    print(f"  Train: {man.train_count}")
    print(f"  Eval:  {man.eval_count}")
    print(f"  Test:  {man.test_count}")
    print("-" * 40)
    print("Source Distribution:")
    for src, count in man.source_distribution.items():
        print(f"  {src}: {count}")
    print("-" * 40)
    print("Task Distribution:")
    for task, count in man.task_distribution.items():
        print(f"  {task}: {count}")
    print("-" * 40)
    print("Language Distribution:")
    for lang, count in man.language_distribution.items():
        print(f"  {lang}: {count}")
    print("-" * 40)
    print("CWE Distribution (Top 5):")
    for cwe, count in sorted(man.cwe_distribution.items(), key=lambda x: x[1], reverse=True)[:5]:
        print(f"  {cwe}: {count}")
    print("="*40)
    
    # Show representative examples
    train_path = os.path.join(output_dir, "train.jsonl")
    if os.path.exists(train_path):
        print("\nRepresentative Examples from Train:")
        seen_tasks = set()
        with open(train_path, "r", encoding="utf-8") as f:
            for line in f:
                ex = json.loads(line)
                assistant_text = ex["messages"][1]["content"]
                
                task = "binary"
                if "vulnerability" in assistant_text:
                    task = "detection"
                elif "Here is the secured version" in assistant_text:
                    task = "patch"
                    
                if task not in seen_tasks:
                    seen_tasks.add(task)
                    print(f"\n[{task.upper()} TASK]")
                    print(f"USER: {ex['messages'][0]['content'][:150]}...")
                    print(f"ASSISTANT: {assistant_text[:150]}...")


if __name__ == "__main__":
    main()

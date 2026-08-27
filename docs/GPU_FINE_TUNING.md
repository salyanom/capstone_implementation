# GPU Fine-Tuning Guide

This guide outlines the exact end-to-end process for generating the security dataset and fine-tuning the LLM on your college GPU system.

## 1. Initial Setup

Once you pull this repository onto your GPU server, ensure your environment is set up properly.

```bash
# Clone or pull the repository
git pull origin main

# Install dependencies if you haven't already
pip install -r requirements.txt

# Ensure you are logged into Hugging Face (if required for large datasets)
huggingface-cli login
```

## 2. Generate the Preprocessed Dataset

You will use the new offline pipeline to stream the datasets directly from Hugging Face, run them through the canonical `core/security_datasets/preprocess.py` logic, deduplicate them across all sources, and export them into a structured `ChatML` JSONL format.

Run the following command to download and process the entire dataset. Note that this might take a few minutes as Hugging Face caches the raw data.

```bash
python scripts/export_finetune_dataset.py \
    --output data/finetune_export \
    --limit-juliet 100000 \
    --limit-primevul 100000 \
    --limit-bigvul 100000 \
    --limit-devign 100000
```
*(Feel free to adjust or remove the `--limit` flags to process the entire dataset. Depending on the size, processing the full corpus can take some time.)*

### Expected Output
This command will create the following files in `data/finetune_export/`:
* `train.jsonl` - Your primary training data in ChatML format.
* `eval.jsonl` - Your evaluation data (guaranteed no leakage from train).
* `test.jsonl` - A hold-out set for final metrics.
* `manifest.json` - A detailed metadata file tracking how many records were dropped, deduplicated, and split.

## 3. Fine-Tune the LLM

Once `data/finetune_export/train.jsonl` exists, you can begin the Parameter-Efficient Fine-Tuning (LoRA) process. 

The training script has been updated to automatically read the advanced `ChatML` format that instruction-tuned models natively understand.

```bash
# Run the fine-tuning script
python scripts/train_lora.py --input data/finetune_export/train.jsonl --output outputs/lora_final
```

### What this script does:
1. Loads `deepseek-ai/deepseek-coder-6.7b-instruct` in 16-bit precision.
2. Formats your `train.jsonl` using the `tokenizer.apply_chat_template()` method.
3. Attaches a LoRA adapter to the `q_proj` and `v_proj` attention layers.
4. Trains for 3 epochs with a learning rate of `2e-4`.
5. Saves the final trained adapter weights to `outputs/lora_final/`.

## 4. Troubleshooting on the GPU Node

* **CUDA Out of Memory (OOM):** If you run out of VRAM, edit `scripts/train_lora.py` and implement QLoRA by passing `load_in_4bit=True` to the `AutoModelForCausalLM.from_pretrained` call (requires the `bitsandbytes` library).
* **Network Timeouts:** If the dataset export script hangs, Hugging Face might be struggling to download the metadata. Try rerunning it. The Hugging Face `datasets` library caches progress automatically in `~/.cache/huggingface/datasets`.

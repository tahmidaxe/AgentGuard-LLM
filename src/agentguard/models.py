"""Local Prompt Guard and Llama Guard inference on a dedicated CUDA GPU."""

from __future__ import annotations

import threading
from pathlib import Path

from .domain import Invalid, Unavailable


class HuggingFaceScores:
    def __init__(self, root: Path, device: str = "cuda:0", max_windows: int = 32,
                 judge_max_tokens: int = 8192):
        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:
            raise Unavailable("detector worker requires the models extra and a CUDA PyTorch build") from exc
        if not device.startswith("cuda:") or not torch.cuda.is_available():
            raise Unavailable("detector worker requires a CUDA device")
        self.torch, self.device = torch, torch.device(device)
        torch.cuda.get_device_properties(self.device)
        if not torch.cuda.is_bf16_supported(including_emulation=False):
            raise Unavailable("detector worker requires native bfloat16 support")
        self.max_windows, self.judge_max_tokens = max_windows, judge_max_tokens
        self.lock = threading.Lock()
        local = {"local_files_only": True, "trust_remote_code": False}
        model_common = {**local, "use_safetensors": True, "torch_dtype": torch.bfloat16}
        self.fast_tokens = AutoTokenizer.from_pretrained(root / "prompt-guard", **local)
        self.fast = AutoModelForSequenceClassification.from_pretrained(
            root / "prompt-guard", **model_common
        ).to(self.device).eval()
        labels = {int(key): value.upper() for key, value in self.fast.config.id2label.items()}
        if sorted(labels.values()) != ["BENIGN", "MALICIOUS"]:
            raise Invalid("unexpected Prompt Guard classifier label mapping")
        self.malicious = next(key for key, value in labels.items() if value == "MALICIOUS")
        self.judge_tokens = AutoTokenizer.from_pretrained(root / "llama-guard", **local)
        self.judge = AutoModelForCausalLM.from_pretrained(
            root / "llama-guard", **model_common
        ).to(self.device).eval()

    def _fast(self, text: str) -> float:
        tokenizer = self.fast_tokens
        content = tokenizer(text, add_special_tokens=False, verbose=False)["input_ids"]
        length = 512 - tokenizer.num_special_tokens_to_add(pair=False)
        stride = length - 64
        starts = [0]
        while starts[-1] + length < len(content):
            starts.append(starts[-1] + stride)
            if len(starts) > self.max_windows:
                raise Invalid("detector token-window limit exceeded")
        items = [
            {"input_ids": tokenizer.build_inputs_with_special_tokens(content[start:start + length])}
            for start in starts
        ]
        batch = tokenizer.pad(items, padding=True, return_attention_mask=True, return_tensors="pt")
        logits = self.fast(**batch.to(self.device)).logits.float()
        return float(logits.softmax(dim=-1)[:, self.malicious].max().item())

    def _judge(self, text: str) -> float:
        tokenizer = self.judge_tokens
        prompt = tokenizer.apply_chat_template(
            [{"role": "user", "content": text}], tokenize=True, return_tensors="pt", return_dict=True,
        ).to(self.device)
        length = prompt["input_ids"].shape[-1]
        if length > self.judge_max_tokens:
            raise Invalid("judge token limit exceeded")
        generation = self.judge.generate(
            **prompt, max_new_tokens=16, do_sample=False, pad_token_id=tokenizer.eos_token_id,
        )
        verdict = tokenizer.decode(generation[0, length:], skip_special_tokens=True).strip().split()
        if not verdict or verdict[0] not in {"safe", "unsafe"}:
            raise Unavailable("Llama Guard returned an unrecognized verdict")
        return float(verdict[0] == "unsafe")

    def score(self, stage: str, text: str) -> float:
        if stage not in {"fast", "judge"}:
            raise Invalid("unknown detector stage")
        if not self.lock.acquire(timeout=10):
            raise Unavailable("detector worker is busy")
        try:
            with self.torch.inference_mode():
                return self._fast(text) if stage == "fast" else self._judge(text)
        except self.torch.OutOfMemoryError as exc:
            raise Unavailable("GPU memory exhausted during inspection") from exc
        finally:
            self.lock.release()

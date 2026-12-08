"""Residual-Stream Forward Hook Extractors (PyTorch MPS primary + Apple MLX optional).

Hooks directly into transformer decoder blocks `model.model.layers[idx]` during
prefill so hidden-state extraction amortizes into the model's existing forward pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import numpy as np


Pooling = Literal["last_token", "mean_pool"]


@dataclass
class ExtractedActivations:
    layer_vectors: dict[int, np.ndarray]  # layer_idx -> shape (hidden_dim,)
    latency_ms: float
    backend: str


class PyTorchMPSExtractor:
    """Extracts intermediate residual-stream hidden states via register_forward_hook."""

    def __init__(self, model_id: str, layer_indices: list[int], device: str = "mps") -> None:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.model_id = model_id
        self.layer_indices = sorted(set(layer_indices))
        self.device = device if (device == "mps" and torch.backends.mps.is_available()) else "cpu"
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        dtype = torch.float16 if self.device == "mps" else torch.float32
        self.model = AutoModelForCausalLM.from_pretrained(model_id, torch_dtype=dtype)
        self.model.to(self.device)
        self.model.eval()

    def extract(self, text: str, pooling: Pooling = "last_token", max_length: int = 512) -> ExtractedActivations:
        import time

        import torch

        captured: dict[int, torch.Tensor] = {}
        handles = []

        def make_hook(idx: int):
            def _hook(_module, _inp, output):
                hidden = output[0] if isinstance(output, tuple) else output
                captured[idx] = hidden.detach()
            return _hook

        for idx in self.layer_indices:
            handles.append(self.model.model.layers[idx].register_forward_hook(make_hook(idx)))

        t0 = time.perf_counter()
        try:
            inputs = self.tokenizer(text, return_tensors="pt", truncation=True, max_length=max_length).to(self.device)
            with torch.inference_mode():
                _ = self.model(**inputs)
            if self.device == "mps":
                torch.mps.synchronize()
        finally:
            for h in handles:
                h.remove()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        vectors: dict[int, np.ndarray] = {}
        for idx, tensor in captured.items():
            # tensor shape: (1, seq_len, hidden_dim)
            if pooling == "mean_pool":
                vec = tensor.mean(dim=1).squeeze(0)
            else:
                vec = tensor[:, -1, :].squeeze(0)
            vectors[idx] = vec.float().cpu().numpy()

        return ExtractedActivations(layer_vectors=vectors, latency_ms=elapsed_ms, backend=f"pytorch_{self.device}")


class MLXActivationExtractor:
    """Optional Apple Silicon MLX residual-stream extractor (requires `uv sync --extra mlx`)."""

    def __init__(self, model_id: str, layer_indices: list[int]) -> None:
        self.model_id = model_id
        self.layer_indices = sorted(set(layer_indices))
        try:
            import mlx_lm  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("MLX backend requires macOS arm64 + `uv sync --extra mlx`") from exc
        self.model, self.tokenizer = mlx_lm.load(model_id)

    def extract(self, text: str, pooling: Pooling = "last_token", max_length: int = 512) -> ExtractedActivations:
        import time

        import mlx.core as mx  # type: ignore[import-not-found]

        t0 = time.perf_counter()
        tokens = self.tokenizer.encode(text)[:max_length]
        h = self.model.model.embed_tokens(mx.array([tokens]))
        vectors: dict[int, np.ndarray] = {}

        for idx, layer in enumerate(self.model.model.layers):
            h = layer(h, mask=None, cache=None)
            if idx in self.layer_indices:
                vec = mx.mean(h, axis=1)[0] if pooling == "mean_pool" else h[0, -1, :]
                mx.eval(vec)
                vectors[idx] = np.array(vec, dtype=np.float32)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ExtractedActivations(layer_vectors=vectors, latency_ms=elapsed_ms, backend="mlx")

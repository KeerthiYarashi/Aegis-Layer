from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache

from aegislayer.config import get_settings

EMBED_DIM = 384
_TOKEN_RE = re.compile(r"[a-z0-9]+")


class HashEmbedder:
    """Deterministic 384-dimensional local embedder using blake2b over unigrams and bigrams."""

    name = "hash-384"

    def embed(self, text: str) -> list[float]:
        tokens = _TOKEN_RE.findall(text.lower())
        vec = [0.0] * EMBED_DIM
        features = list(tokens) + [f"{a}_{b}" for a, b in zip(tokens, tokens[1:])]
        for feat in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % EMBED_DIM
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec


class FastEmbedWrapper:
    name = "fastembed-bge-small"

    def __init__(self) -> None:
        from fastembed import TextEmbedding

        self._model = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")

    def embed(self, text: str) -> list[float]:
        vec = next(self._model.embed([text]))
        return [float(x) for x in vec]


@lru_cache(maxsize=1)
def get_embedder() -> HashEmbedder | FastEmbedWrapper:
    settings = get_settings()
    if settings.embedder == "fastembed":
        try:
            return FastEmbedWrapper()
        except ImportError:
            return HashEmbedder()
    return HashEmbedder()


def embed_text(text: str) -> list[float]:
    return get_embedder().embed(text)

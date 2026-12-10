"""Bounded, fail-closed detector cascade and a private inference client."""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from http.client import HTTPException
from typing import Protocol
from urllib import error, parse, request

from .domain import Invalid, Rates, Unavailable, canonical, parse_json, probability
from .policy import DetectorSettings, object_fields


class Scores(Protocol):
    def score(self, stage: str, text: str) -> float:
        ...


@dataclass(frozen=True)
class Evidence:
    stage: str
    score: float
    flagged: bool
    rates: Rates
    fast_score: float

    def encode(self) -> dict:
        return {"stage": self.stage, "score": self.score, "flagged": self.flagged,
                "alpha": self.rates.alpha, "beta": self.rates.beta, "fast_score": self.fast_score}


class Detector:
    def __init__(self, settings: DetectorSettings, scores: Scores, fast_cutoff: float, judge_cutoff: float):
        self.settings, self.scores = settings, scores
        self.fast_cutoff = probability(fast_cutoff, "fast decision cutoff")
        self.judge_cutoff = probability(judge_cutoff, "judge decision cutoff")

    def inspect(self, encoded: bytes, mandatory: bool) -> Evidence:
        from json import dumps

        # Present Unicode normally to the detector while preserving JSON structure.
        raw = dumps(parse_json(encoded), ensure_ascii=False, allow_nan=False)
        text = raw.encode("utf-8", errors="backslashreplace").decode("utf-8")
        if len(text) > self.settings.max_text_chars:
            raise Invalid("message exceeds detector input limit")
        fast = probability(self.scores.score("fast", text), "fast detector score")
        if mandatory or self.settings.band_low <= fast <= self.settings.band_high:
            judge = probability(self.scores.score("judge", text), "judge detector score")
            return Evidence("judge", judge, judge >= self.judge_cutoff, self.settings.judge, fast)
        return Evidence("fast", fast, fast >= self.fast_cutoff, self.settings.fast, fast)


class FixtureScores:
    """Constant score source for integration tests and the local walkthrough."""

    def __init__(self, scores: dict[str, float] | None = None):
        self.scores = {"fast": 0.1, "judge": 0.1} if scores is None else scores.copy()

    def score(self, stage: str, text: str) -> float:
        return self.scores[stage]


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RemoteScores:
    def __init__(self, base_url: str, tls: ssl.SSLContext, timeout: float):
        parts = parse.urlsplit(base_url)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment or parts.path not in {"", "/"}):
            raise Invalid("detector requires a dedicated HTTPS origin")
        self.url = base_url.rstrip("/")
        self.timeout = timeout
        self.opener = request.build_opener(
            request.ProxyHandler({}), NoRedirect(), request.HTTPSHandler(context=tls),
        )

    def _post(self, route: str, payload: dict):
        query = request.Request(self.url + route, canonical(payload),
                                {"Content-Type": "application/json"}, method="POST")
        try:
            with self.opener.open(query, timeout=self.timeout) as response:
                data = parse_json(response.read(4097))
        except (OSError, error.URLError, HTTPException, ValueError) as exc:
            raise Unavailable("trusted detector is unavailable or returned invalid evidence") from exc
        return data

    def require_cuda_backend(self):
        if self._post("/ready", {}) != {"backend": "cuda-transformers", "status": "ready"}:
            raise Unavailable("the full-size workload requires the CUDA detector worker")

    def score(self, stage: str, text: str) -> float:
        try:
            data = self._post("/score", {"stage": stage, "text": text})
            body = object_fields(data, {"score"}, set(), "detector response")
            return probability(body["score"], "detector response score")
        except Invalid as exc:
            raise Unavailable("trusted detector returned invalid evidence") from exc

from __future__ import annotations

import json
import math
import random
from typing import Any

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest as _SklearnIsolationForest

    _SKLEARN_AVAILABLE = True
except Exception:
    _SKLEARN_AVAILABLE = False


class _PureIsolationTree:
    """Lightweight pure-Python Isolation Tree fallback when native DLLs are blocked."""

    def __init__(self, max_depth: int, rng: random.Random) -> None:
        self.max_depth = max_depth
        self.rng = rng
        self.split_attr: int | None = None
        self.split_val: float = 0.0
        self.left: _PureIsolationTree | None = None
        self.right: _PureIsolationTree | None = None
        self.size: int = 0

    def fit(self, data: list[list[float]], depth: int = 0) -> None:
        self.size = len(data)
        if depth >= self.max_depth or self.size <= 1:
            return
        dim = len(data[0])
        attrs = list(range(dim))
        self.rng.shuffle(attrs)
        for attr in attrs:
            col = [row[attr] for row in data]
            lo, hi = min(col), max(col)
            if hi > lo:
                self.split_attr = attr
                self.split_val = self.rng.uniform(lo, hi)
                left_rows = [r for r in data if r[attr] < self.split_val]
                right_rows = [r for r in data if r[attr] >= self.split_val]
                self.left = _PureIsolationTree(self.max_depth, self.rng)
                self.right = _PureIsolationTree(self.max_depth, self.rng)
                self.left.fit(left_rows, depth + 1)
                self.right.fit(right_rows, depth + 1)
                return

    def path_length(self, row: list[float], depth: int = 0) -> float:
        if self.split_attr is None or self.left is None or self.right is None:
            if self.size <= 1:
                return float(depth)
            return float(depth) + _c_factor(self.size)
        if row[self.split_attr] < self.split_val:
            return self.left.path_length(row, depth + 1)
        return self.right.path_length(row, depth + 1)


def _c_factor(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class AnomalyDetector:
    """Unsupervised IsolationForest anomaly scorer for enterprise security telemetry."""

    def __init__(self) -> None:
        py_rng = random.Random(42)
        n = 260
        normal_rows: list[list[float]] = [
            [
                float(py_rng.randint(0, 2)),
                py_rng.uniform(0.0, 120.0),
                0.0,
                0.0,
                py_rng.uniform(0.0, 2.2),
                0.0,
                0.0,
            ]
            for _ in range(n)
        ]

        self._use_sklearn = False
        self._trees: list[_PureIsolationTree] = []
        self._sample_size = 128

        if _SKLEARN_AVAILABLE:
            try:
                arr = np.array(normal_rows, dtype=float)
                self._model = _SklearnIsolationForest(contamination=0.05, random_state=42, n_estimators=80)
                self._model.fit(arr)
                self._use_sklearn = True
                return
            except Exception:
                self._use_sklearn = False

        max_depth = math.ceil(math.log2(self._sample_size))
        for _ in range(48):
            sample = py_rng.sample(normal_rows, self._sample_size)
            tree = _PureIsolationTree(max_depth=max_depth, rng=py_rng)
            tree.fit(sample)
            self._trees.append(tree)

    def extract_features(self, log_obj: dict[str, Any], ioc_match_count: int = 0) -> tuple[list[float], list[str]]:
        raw_text = json.dumps(log_obj).lower()
        failed_attempts = float(min(100, int(log_obj.get("failed_attempts", 0) or 0)))
        geo_km = float(min(15000, int(log_obj.get("geo_distance_km", 0) or 0)))
        if log_obj.get("impossible_travel") and geo_km == 0:
            geo_km = 8500.0

        obf_tokens = ("-enc", "encodedcommand", "winword.exe", "vssadmin", "lsass", "procdump", "postinstall", "psexec")
        obf_hits = sum(1 for tok in obf_tokens if tok in raw_text)
        obf_score = float(min(5, obf_hits))

        priv_tokens = ("attachuserpolicy", "createpolicyversion", "administratoraccess", "assumerole", "sudo", "oauth", "inbox_rule")
        priv_score = float(min(4, sum(1 for tok in priv_tokens if tok in raw_text)))

        objs = float(log_obj.get("objects_downloaded", 0) or 0)
        bytes_out = float(log_obj.get("bytes_out", 0) or 0)
        vol_log = math.log1p(max(objs, bytes_out / 1024.0))

        jitter = log_obj.get("beacon_jitter_pct")
        low_jitter = 1.0 if (jitter is not None and float(jitter) < 10.0) else 0.0

        features = [failed_attempts, geo_km, obf_score, priv_score, vol_log, low_jitter, float(ioc_match_count)]
        factors: list[str] = []
        if failed_attempts >= 10:
            factors.append(f"High auth failure burst ({int(failed_attempts)})")
        if geo_km >= 1500:
            factors.append(f"Anomalous geo shift ({int(geo_km)} km)")
        if obf_score > 0:
            factors.append("Obfuscated / LOLBin execution pattern")
        if priv_score > 0:
            factors.append("Privileged IAM / account modification signal")
        if vol_log >= 4.0:
            factors.append("High-volume outbound data transfer")
        if low_jitter > 0:
            factors.append("Low-jitter periodic C2 beacon signature")
        if ioc_match_count > 0:
            factors.append(f"{ioc_match_count} Threat Intel IOC match(es)")
        return features, factors

    def score(self, log_obj: dict[str, Any], ioc_match_count: int = 0) -> dict[str, Any]:
        features, factors = self.extract_features(log_obj, ioc_match_count=ioc_match_count)

        if self._use_sklearn:
            arr = np.array([features], dtype=float)
            pred = int(self._model.predict(arr)[0])
            raw_df = float(self._model.decision_function(arr)[0])
            anomaly_score = int(round(max(4, min(99, (0.22 - raw_df) * 190.0))))
            is_anom = pred == -1 or anomaly_score >= 60
            model_name = "scikit-learn IsolationForest (v1)"
        else:
            avg_path = sum(t.path_length(features) for t in self._trees) / max(1, len(self._trees))
            c_n = _c_factor(self._sample_size)
            raw_s = math.pow(2.0, -avg_path / c_n) if c_n > 0 else 0.5
            anomaly_score = int(round(max(4, min(99, (raw_s - 0.35) * 190.0))))
            is_anom = raw_s >= 0.60 or anomaly_score >= 60
            model_name = "IsolationForest (Pure-Python Runtime)"

        if factors and anomaly_score < 55:
            anomaly_score = min(98, anomaly_score + 20 * len(factors))

        return {
            "ml_model": model_name,
            "ml_anomaly_score": anomaly_score,
            "is_anomalous": is_anom or bool(factors),
            "ml_factors": factors or ["Within baseline telemetry distribution"],
        }


_DETECTOR: AnomalyDetector | None = None


def get_anomaly_detector() -> AnomalyDetector:
    global _DETECTOR
    if _DETECTOR is None:
        _DETECTOR = AnomalyDetector()
    return _DETECTOR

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
                py_rng.uniform(0.0, 150.0),
                0.0,
                0.0,
                py_rng.uniform(0.0, 2.5),
                0.0,
                0.0,
            ]
            for _ in range(n)
        ]

        self._use_sklearn = False
        self._trees: list[_PureIsolationTree] = []
        self._sample_size = 128
        self.model_version = "v2-calibrated-iforest"
        self.threshold = 60.0
        self._baseline_mean: list[float] = [0.0] * 7
        self._baseline_std: list[float] = [1.0] * 7
        self._df_low = -0.15
        self._df_high = 0.22
        self._fit_rows(normal_rows, rng=py_rng)

    def _fit_rows(self, normal_rows: list[list[float]], rng: random.Random | None = None) -> None:
        py_rng = rng or random.Random(42)
        n_rows = max(1, len(normal_rows))
        cols = len(normal_rows[0])
        self._baseline_mean = [sum(r[i] for r in normal_rows) / n_rows for i in range(cols)]
        self._baseline_std = [
            max(1e-6, math.sqrt(sum((r[i] - self._baseline_mean[i]) ** 2 for r in normal_rows) / n_rows))
            for i in range(cols)
        ]

        if _SKLEARN_AVAILABLE:
            try:
                arr = np.array(normal_rows, dtype=float)
                self._model = _SklearnIsolationForest(contamination=0.02, random_state=42, n_estimators=80)
                self._model.fit(arr)
                dfs = sorted(float(x) for x in self._model.decision_function(arr))
                self._df_low = dfs[0] - 0.02
                self._df_high = dfs[min(len(dfs) - 1, int(len(dfs) * 0.95))]
                self._use_sklearn = True
                return
            except Exception:
                self._use_sklearn = False

        self._trees = []
        max_depth = math.ceil(math.log2(min(self._sample_size, n_rows)))
        for _ in range(48):
            sample = py_rng.sample(normal_rows, min(self._sample_size, n_rows))
            tree = _PureIsolationTree(max_depth=max_depth, rng=py_rng)
            tree.fit(sample)
            self._trees.append(tree)

    def extract_features(self, log_obj: dict[str, Any], ioc_match_count: int = 0) -> tuple[list[float], list[str]]:
        raw_text = json.dumps(log_obj).lower()
        ev_code = str(log_obj.get("EventID", log_obj.get("EventCode", ""))).strip()
        failed_attempts = float(min(100, int(log_obj.get("failed_attempts", 0) or 0)))
        if failed_attempts == 0 and (ev_code == "4625" or "failed password" in raw_text or "invalid user" in raw_text):
            failed_attempts = 12.0

        geo_km = float(min(15000, int(log_obj.get("geo_distance_km", 0) or 0)))
        if log_obj.get("impossible_travel") and geo_km == 0:
            geo_km = 8500.0

        obf_tokens = (
            "-enc",
            "encodedcommand",
            "winword.exe",
            "vssadmin",
            "lsass",
            "procdump",
            "postinstall",
            "psexec",
            "certutil",
            "mshta",
            "rundll32",
        )
        obf_hits = sum(1 for tok in obf_tokens if tok in raw_text)
        if ev_code in ("4104", "4688") and obf_hits == 0 and any(k in raw_text for k in ("powershell", "cmd.exe", "wscript")):
            obf_hits = 1
        obf_score = float(min(5, obf_hits))

        priv_tokens = ("attachuserpolicy", "createpolicyversion", "administratoraccess", "assumerole", "sudo", "oauth", "inbox_rule", "useradd")
        priv_hits = sum(1 for tok in priv_tokens if tok in raw_text)
        if ev_code in ("4672", "4697", "4698", "4720", "7045"):
            priv_hits += 1
        priv_score = float(min(4, priv_hits))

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

    def _calibrate_sklearn_score(self, raw_df: float) -> int:
        # _df_high = 95th percentile (deep inlier), _df_low = 2nd percentile (normal edge)
        span = max(0.05, self._df_high - self._df_low)
        if raw_df >= self._df_low:
            # Map normal baseline distribution cleanly onto [8, 46] (below anomaly threshold 60)
            inlier_pos = min(1.0, max(0.0, (self._df_high - raw_df) / span))
            scaled = 8.0 + inlier_pos * 38.0
        else:
            # True IsolationForest outliers beyond normal edge scale into [58, 99]
            excess = (self._df_low - raw_df) / span
            scaled = 58.0 + min(41.0, excess * 55.0)
        return int(round(max(4.0, min(99.0, scaled))))

    def score(self, log_obj: dict[str, Any], ioc_match_count: int = 0) -> dict[str, Any]:
        features, factors = self.extract_features(log_obj, ioc_match_count=ioc_match_count)
        z_drift = round(max(abs(f - m) / s for f, m, s in zip(features, self._baseline_mean, self._baseline_std)), 2)

        if self._use_sklearn:
            arr = np.array([features], dtype=float)
            raw_df = float(self._model.decision_function(arr)[0])
            anomaly_score = self._calibrate_sklearn_score(raw_df)
            model_name = f"scikit-learn IsolationForest ({self.model_version})"
        else:
            avg_path = sum(t.path_length(features) for t in self._trees) / max(1, len(self._trees))
            c_n = _c_factor(self._sample_size)
            raw_s = math.pow(2.0, -avg_path / c_n) if c_n > 0 else 0.5
            anomaly_score = int(round(max(4, min(99, (raw_s - 0.35) * 190.0))))
            model_name = f"IsolationForest Pure-Python ({self.model_version})"

        if factors:
            obf_bonus = int(features[2] * 7.0)
            factor_floor = min(98, 60 + 14 * len(factors) + obf_bonus)
            anomaly_score = max(anomaly_score, factor_floor)

        is_anom = anomaly_score >= self.threshold or bool(factors)
        return {
            "ml_model": model_name,
            "model_version": self.model_version,
            "ml_anomaly_score": anomaly_score,
            "is_anomalous": is_anom,
            "feature_drift_z": z_drift,
            "ml_factors": factors or ["Within baseline telemetry distribution"],
        }

    def retrain_from_feedback(self, conn: Any) -> dict[str, Any]:
        """Incorporate analyst-confirmed benign/false-positive telemetry back into baseline."""
        py_rng = random.Random(42)
        rows = [
            [
                float(py_rng.randint(0, 2)),
                float(py_rng.choice([0, 0, 0, 25, 120])),
                0.0,
                0.0,
                round(math.log1p(py_rng.uniform(1.0, 8.0)), 3),
                0.0,
                0.0,
            ]
            for _ in range(260)
        ]
        fp_rows = conn.execute(
            "SELECT raw_log_json FROM alerts WHERE status = 'false_positive' ORDER BY updated_at DESC LIMIT 200"
        ).fetchall()
        added_fp = 0
        for r in fp_rows:
            try:
                log_obj = json.loads(r["raw_log_json"])
                if isinstance(log_obj, dict):
                    feats, _ = self.extract_features(log_obj, ioc_match_count=0)
                    rows.append(feats)
                    added_fp += 1
            except Exception:
                continue

        if added_fp >= 5:
            self.threshold = min(75.0, 60.0 + min(10.0, added_fp * 0.5))
        else:
            self.threshold = 60.0
        self.model_version = f"v2-feedback-{len(rows)}"
        self._fit_rows(rows, rng=py_rng)
        return {
            "model_version": self.model_version,
            "baseline_samples": len(rows),
            "false_positive_feedback_samples": added_fp,
            "calibrated_threshold": self.threshold,
        }


_DETECTOR: AnomalyDetector | None = None


def get_anomaly_detector() -> AnomalyDetector:
    global _DETECTOR
    if _DETECTOR is None:
        _DETECTOR = AnomalyDetector()
    return _DETECTOR

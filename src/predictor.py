import json
import os
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any
from urllib.parse import urlparse
from src.features import url_to_features, TRUSTED_DOMAINS


class HybridPredictor:
    def __init__(self, models_dir: str):
        self.models_dir = models_dir
        self.clf = None
        self.anom = None
        self.p_threshold = 0.5
        self.a_threshold = -0.5
        self.model_version = None
        self.feature_columns = None
        self.dropped_features = []
        self.last_loaded = 0

    def load_models(self):
        sup_path = os.path.join(self.models_dir, "lgbm_supervised.joblib")
        anom_path = os.path.join(self.models_dir, "isoforest_anomaly.joblib")
        cfg_path  = os.path.join(self.models_dir, "hybrid_config.json")

        for path in [sup_path, anom_path, cfg_path]:
            if not os.path.exists(path):
                raise FileNotFoundError(f"Missing model file: {path}")

        print("Reloading models...")
        self.clf  = joblib.load(sup_path)
        self.anom = joblib.load(anom_path)

        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        self.p_threshold      = float(cfg["p_threshold"])
        self.a_threshold      = float(cfg["a_threshold"])
        self.model_version    = cfg.get("model_version")
        self.feature_columns  = cfg.get("feature_columns")
        self.dropped_features = cfg.get("dropped_features", [])

    def check_reload(self):
        sup_path = os.path.join(self.models_dir, "lgbm_supervised.joblib")
        cfg_path = os.path.join(self.models_dir, "hybrid_config.json")

        if not os.path.exists(sup_path) or not os.path.exists(cfg_path):
            return

        modified = max(
            os.path.getmtime(sup_path),
            os.path.getmtime(cfg_path)
        )

        if self.clf is None or modified != self.last_loaded:
            self.load_models()
            self.last_loaded = modified

    def _is_trusted(self, url: str) -> bool:
        """
        Returns True if the URL's registered domain is a known-good brand.
        Strips www. before checking so www.facebook.com → facebook.com.
        """
        try:
            parsed = urlparse(url if "://" in url else "http://" + url)
            host = (parsed.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            return host in TRUSTED_DOMAINS
        except Exception:
            return False

    def predict(self, url: str) -> Dict[str, Any]:
        self.check_reload()

        # ── Trusted domain short-circuit ─────────────────────────────────
        # Known-good domains skip the anomaly model entirely to prevent
        # false positives on www.facebook.com, accounts.google.com, etc.
        trusted = self._is_trusted(url)

        # ── Feature extraction ────────────────────────────────────────────
        X_array = url_to_features(url).toarray()
        X = pd.DataFrame(X_array)

        # Drop zero-variance columns removed during training
        if self.dropped_features:
            cols_to_drop = [c for c in self.dropped_features if c in X.columns]
            X = X.drop(columns=cols_to_drop)

        # Align column order to what the model expects
        if self.feature_columns is not None:
            try:
                X = X[self.feature_columns]
            except KeyError:
                pass

        # ── Scores ────────────────────────────────────────────────────────
        proba      = float(self.clf.predict_proba(X)[:, 1][0])
        anom_score = float(self.anom.score_samples(X.values)[0])

        sup_flag  = proba >= self.p_threshold

        # Trusted domains: never flag based on anomaly score alone
        anom_flag = False if trusted else (anom_score <= self.a_threshold)

        # ── Decision ──────────────────────────────────────────────────────
        if sup_flag and anom_flag:
            reason = "both"
        elif sup_flag:
            reason = "supervised"
        elif anom_flag:
            reason = "anomaly"
        else:
            reason = "none"

        return {
            "url":           url,
            "is_phishing":   int(sup_flag or anom_flag),
            "prob_phishing": round(proba, 6),
            "anomaly_score": round(anom_score, 6),
            "reason":        reason,
            "p_threshold":   self.p_threshold,
            "a_threshold":   self.a_threshold,
            "model_version": self.model_version,
        }
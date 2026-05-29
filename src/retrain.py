import joblib
import json
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import f1_score, precision_score, recall_score, classification_report
from lightgbm import LGBMClassifier
import lightgbm as lgb
from features import url_to_features
import os
import warnings
warnings.filterwarnings("ignore", category=UserWarning)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models")
DATA_PATH = os.path.join(BASE_DIR, "data", "combined_updated.csv")


def retrain():
    print("Retraining started...")
    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH)

    print(f"Dataset size: {len(df)} rows")
    label_counts = df["label"].value_counts()
    print(f"Label distribution:\n{label_counts}")

    # ── Feature extraction ──────────────────────────────────────
    print("Extracting features...")
    X_list = []
    failed = 0
    reference_size = None

    for url in df["url"]:
        try:
            feats = url_to_features(url).toarray()[0]
            if reference_size is None:
                reference_size = len(feats)
            if len(feats) != reference_size:
                feats = np.zeros(reference_size)
                failed += 1
            X_list.append(feats)
        except Exception as e:
            size = reference_size if reference_size else 14
            X_list.append(np.zeros(size))
            failed += 1

    if failed > 0:
        print(f"  [WARN] {failed} URLs failed feature extraction.")

    X = pd.DataFrame(X_list)
    y = df["label"].values

    print(f"Feature matrix shape: {X.shape}")

    # ── Feature diagnostics ─────────────────────────────────────
    nunique = X.nunique()
    print(f"\nFeature unique value counts:\n{nunique}")

    usable = (nunique > 1).sum()
    print(f"\n  Usable features (>1 unique value): {usable} / {X.shape[1]}")

    if usable < 5:
        print("  [CRITICAL] Fewer than 5 usable features — your url_to_features()")
        print("             function is producing near-constant output.")
        print("             The model CANNOT learn anything meaningful.")
        print("             You must fix features.py before retraining.\n")

    # Drop zero-variance columns
    zero_var = nunique[nunique <= 1].index.tolist()
    if zero_var:
        print(f"  Dropping {len(zero_var)} zero-variance columns: {zero_var}")
        X = X.drop(columns=zero_var)

    # ── Class balance ───────────────────────────────────────────
    n_legit = int((y == 0).sum())
    n_phish = int((y == 1).sum())
    ratio = n_phish / n_legit if n_legit > 0 else float("inf")
    scale_pos_weight = n_legit / n_phish if n_phish > 0 else 1.0

    print(f"\n  Legit: {n_legit} | Phishing: {n_phish} | Ratio: {ratio:.2f}x")
    print(f"  scale_pos_weight: {scale_pos_weight:.3f}")

    if ratio > 5:
        print("  [WARN] Severe class imbalance — run merge_dataset.py with USE_BALANCE=True")

    # ── Train/test split ────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    print(f"\n  Train: {len(X_train)} | Test: {len(X_test)}")

    # ── Supervised model ────────────────────────────────────────
    print("\nTraining supervised model...")

    # Use early stopping to prevent useless tree spam
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_train, y_train, test_size=0.15, stratify=y_train, random_state=0
    )

    clf = LGBMClassifier(
        n_estimators=500,
        learning_rate=0.03,
        num_leaves=20,
        min_child_samples=15,
        max_depth=7,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.2,
        reg_lambda=1.0,
        scale_pos_weight=scale_pos_weight,
        random_state=42,
        verbose=-1,            # suppress all LightGBM output
        n_jobs=-1,
    )

    # Fit with early stopping — stops when val metric stops improving
    clf.fit(
        X_tr, y_tr,
        eval_set=[(X_val, y_val)],
        eval_metric="binary_logloss",
        callbacks=[
            lgb.early_stopping(stopping_rounds=30, verbose=False),
            lgb.log_evaluation(period=-1),   # silence per-iteration logs
        ],
    )

    best_iter = clf.best_iteration_
    print(f"  Best iteration: {best_iter} (out of 500 max)")

    # ── Cross-validation ─────────────────────────────────────────
    print("\n  Running 5-fold cross-validation...")
    cv_clf = LGBMClassifier(
        n_estimators=best_iter if best_iter and best_iter > 0 else 100,
        learning_rate=0.03,
        num_leaves=20,
        min_child_samples=15,
        max_depth=7,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.2,
        reg_lambda=1.0,
        scale_pos_weight=scale_pos_weight,
        random_state=42,
        verbose=-1,
        n_jobs=-1,
    )
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(cv_clf, X_train, y_train, cv=cv, scoring="f1")
    print(f"  CV F1 per fold: {[f'{s:.4f}' for s in cv_f1]}")
    print(f"  CV F1:  mean={cv_f1.mean():.4f}  std={cv_f1.std():.4f}")

    if cv_f1.mean() > 0.98:
        print("  [WARN] CV F1 > 0.98 — model is likely still overfitting.")
        print("         This means your features are too easy / not discriminative enough.")
        print("         Fix features.py to add richer URL features.")

    # ── Test set evaluation ──────────────────────────────────────
    y_pred = clf.predict(X_test)
    f1  = f1_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    pre = precision_score(y_test, y_pred, zero_division=0)
    print(f"\n  Test  F1: {f1:.4f} | Recall: {rec:.4f} | Precision: {pre:.4f}")
    print(f"\n  Full classification report:")
    print(classification_report(y_test, y_pred,
                                target_names=["legit", "phishing"],
                                zero_division=0))

    # ── Feature importance ───────────────────────────────────────
    importances = pd.Series(clf.feature_importances_, index=X.columns)
    top10 = importances.nlargest(10)
    zero_imp = (importances == 0).sum()
    print(f"  Top-10 features by importance:")
    for feat, imp in top10.items():
        print(f"    col_{feat}: {imp}")
    if zero_imp > 0:
        print(f"  [WARN] {zero_imp} features have ZERO importance.")
        print(f"         These are dead features — fix url_to_features() to replace them.")

    # ── Anomaly model ────────────────────────────────────────────
    print("\nTraining anomaly model...")
    X_benign = X_train[y_train == 0]
    print(f"  Benign training samples: {len(X_benign)}")

    contamination = min(0.1, max(0.01, n_phish / (n_legit + n_phish)))
    anom = IsolationForest(
        contamination=contamination,
        n_estimators=100,
        random_state=42
    )
    anom.fit(X_benign)

    # Auto-calibrate threshold from test benign scores
    X_test_benign = X_test[y_test == 0]
    if len(X_test_benign) >= 5:
        benign_scores = anom.score_samples(X_test_benign.values)
        a_threshold = float(np.percentile(benign_scores, 5))
        print(f"  Auto a_threshold (5th pct benign scores): {a_threshold:.4f}")
    else:
        a_threshold = -0.85
        print(f"  Using default a_threshold: {a_threshold}")

    # ── Save ─────────────────────────────────────────────────────
    print("\nSaving models...")
    os.makedirs(MODEL_PATH, exist_ok=True)
    joblib.dump(clf,  os.path.join(MODEL_PATH, "lgbm_supervised.joblib"))
    joblib.dump(anom, os.path.join(MODEL_PATH, "isoforest_anomaly.joblib"))

    config = {
        "p_threshold": 0.5,
        "a_threshold": a_threshold,
        "model_version": "retrained_v3",
        "decision_rule": "phishing if (proba >= p_threshold) OR (anom_score <= a_threshold)",
        "feature_columns": X.columns.tolist(),
        "dropped_features": zero_var,
        "cv_f1_mean": float(cv_f1.mean()),
        "cv_f1_std": float(cv_f1.std()),
        "test_f1": float(f1),
        "test_recall": float(rec),
        "test_precision": float(pre),
        "best_iteration": int(best_iter) if best_iter else None,
        "n_train": len(X_train),
        "n_legit": n_legit,
        "n_phishing": n_phish,
    }

    with open(os.path.join(MODEL_PATH, "hybrid_config.json"), "w") as f:
        json.dump(config, f, indent=2)

    print("Retraining complete.")
    print(f"  p_threshold=0.5  |  a_threshold={a_threshold:.4f}")
    print(f"  CV F1={cv_f1.mean():.4f}  |  Test F1={f1:.4f}")


if __name__ == "__main__":
    retrain()
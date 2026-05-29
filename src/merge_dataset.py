import pandas as pd
import os

MAIN_PATH    = "data/combined_data_balanced.csv"
NEW_PHISH_PATH = "data/new_phishing.csv"
NEW_LEGIT_PATH = "data/new_legit.csv"
FEEDBACK_PATH  = "data/feedback.csv"
OUTPUT_PATH    = "data/combined_updated.csv"

MIN_EACH_CLASS = 300   # warn if either class falls below this


def merge():
    frames = []

    for path, label_name in [(MAIN_PATH, "base"),
                              (NEW_PHISH_PATH, "new phishing"),
                              (NEW_LEGIT_PATH, "new legit")]:
        if os.path.exists(path):
            df = pd.read_csv(path)[["url", "label"]]
            print(f"  {label_name:15s}: {len(df):5d} rows")
            frames.append(df)
        else:
            print(f"  [WARN] Not found: {path}")

    if not frames:
        raise RuntimeError("No data files found.")

    df = pd.concat(frames, ignore_index=True)
    df = df.drop_duplicates(subset="url")
    print(f"\nAfter dedup: {len(df)} rows")

    # Feedback
    if os.path.exists(FEEDBACK_PATH):
        try:
            fb = pd.read_csv(FEEDBACK_PATH)
            if {"url", "label"}.issubset(fb.columns):
                fb = fb[["url", "label"]].dropna()
                df = pd.concat([df, fb], ignore_index=True)
                df = df.drop_duplicates(subset="url")
                print(f"After feedback: {len(df)} rows")
        except Exception as e:
            print(f"[WARN] feedback.csv error: {e}")

    # Validate labels
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df[df["label"].isin([0, 1])].copy()
    df["label"] = df["label"].astype(int)

    n_legit = int((df["label"] == 0).sum())
    n_phish = int((df["label"] == 1).sum())
    print(f"\nBefore balancing: {n_legit} legit | {n_phish} phishing")

    for cls, n in [("legit", n_legit), ("phishing", n_phish)]:
        if n < MIN_EACH_CLASS:
            print(f"  [WARN] Only {n} {cls} samples — model will be unreliable.")

    # ── Strict 1:1 balance ──────────────────────────────────────
    # This is the key change: equal classes force the model to learn
    # real discriminative features, not just exploit class frequency.
    min_size = min(n_legit, n_phish)
    legit_df  = df[df["label"] == 0].sample(min_size, random_state=42)
    phish_df  = df[df["label"] == 1].sample(min_size, random_state=42)
    df = pd.concat([legit_df, phish_df], ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)

    print(f"After balancing:  {min_size} legit | {min_size} phishing")
    print(f"Total:            {len(df)} rows")

    os.makedirs("data", exist_ok=True)
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"\nSaved → {OUTPUT_PATH}")


if __name__ == "__main__":
    merge()
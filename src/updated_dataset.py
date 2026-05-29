import pandas as pd
import requests
import os

OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
OUTPUT_PATH = "data/new_phishing.csv"
MAX_PHISHING = 6000


def update():
    print("Downloading OpenPhish feed...")
    try:
        resp = requests.get(OPENPHISH_URL, timeout=60)
        resp.raise_for_status()

        urls = [line.strip() for line in resp.text.splitlines()
                if line.strip() and line.strip().startswith("http")]
        print(f"  Raw feed size: {len(urls)} URLs")

        df = pd.DataFrame({"url": urls[:MAX_PHISHING], "label": 1})

        os.makedirs("data", exist_ok=True)
        df.to_csv(OUTPUT_PATH, index=False)
        print(f"Phishing dataset updated: {len(df)} URLs → {OUTPUT_PATH}")

    except Exception as e:
        print(f"[ERROR] Failed to update phishing dataset: {e}")


if __name__ == "__main__":
    update()
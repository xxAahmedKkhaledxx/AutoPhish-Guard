"""
Run from project root:
    python src/pipeline.py
    python src/pipeline.py --skip-download
    python src/pipeline.py --skip-retrain
"""
import argparse
import sys
import os
import time

# ── Path setup: works whether run from root or from src/ ────────────────────
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.dirname(_THIS_DIR)   # one level up from src/

# Add root to path so both `import retrain` and `import src.retrain` work
sys.path.insert(0, _ROOT_DIR)
sys.path.insert(0, _THIS_DIR)

# Also change cwd to root so relative data/ paths resolve correctly
os.chdir(_ROOT_DIR)


def run_step(name: str, fn):
    print(f"\n{'='*60}")
    print(f"  STEP: {name}")
    print(f"{'='*60}")
    t0 = time.time()
    try:
        fn()
        elapsed = time.time() - t0
        print(f"  ✓ {name} completed in {elapsed:.1f}s")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"  ✗ {name} FAILED: {e}")
        raise


def main():
    parser = argparse.ArgumentParser(description="Auto-Phishing-Guard pipeline")
    parser.add_argument("--skip-download", action="store_true",
                        help="Skip downloading new phishing/legit data")
    parser.add_argument("--skip-retrain", action="store_true",
                        help="Only update data, do not retrain models")
    args = parser.parse_args()

    if not args.skip_download:
        from update_legit import update as update_legit
        from updated_dataset import update as update_phishing

        run_step("Download phishing URLs (OpenPhish)", update_phishing)
        run_step("Download legit URLs (Tranco)", update_legit)
    else:
        print("\n[--skip-download] Skipping data download steps.")

    from merge_dataset import merge
    run_step("Merge + balance dataset", merge)

    if not args.skip_retrain:
        from retrain import retrain
        run_step("Retrain models", retrain)
    else:
        print("\n[--skip-retrain] Skipping model retraining.")

    print(f"\n{'='*60}")
    print("  Pipeline complete!")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
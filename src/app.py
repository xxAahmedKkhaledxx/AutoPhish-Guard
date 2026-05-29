import os
import csv
from datetime import datetime
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from src.predictor import HybridPredictor
from src.schemas import PredictRequest, PredictResponse

app = FastAPI(title="AutoPhish-Gaurd API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODELS_DIR = os.environ.get(
    "MODELS_DIR",
    os.path.join(BASE_DIR, "..", "models")
)

LOG_PATH = os.path.join(BASE_DIR, "..", "logs.csv")
FEEDBACK_PATH = os.path.join(BASE_DIR, "..", "feedback.csv")

predictor = HybridPredictor(models_dir=MODELS_DIR)


def log_prediction(url, result):
    file_exists = os.path.exists(LOG_PATH)

    with open(LOG_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow([
                "timestamp",
                "url",
                "is_phishing",
                "prob",
                "anomaly_score",
                "reason"
            ])

        writer.writerow([
            datetime.utcnow().isoformat(),
            url,
            result["is_phishing"],
            result["prob_phishing"],
            result["anomaly_score"],
            result["reason"]
        ])


def save_feedback(url, label):
    file_exists = os.path.exists(FEEDBACK_PATH)

    with open(FEEDBACK_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow(["timestamp", "url", "label"])

        writer.writerow([
            datetime.utcnow().isoformat(),
            url,
            label
        ])


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/predict", response_model=PredictResponse)
def predict(req: PredictRequest):
    url = req.url.strip()

    if not url:
        raise HTTPException(status_code=400, detail="Empty URL")

    try:
        result = predictor.predict(url)

        log_prediction(url, result)

        return result

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Prediction error: {e}")


@app.post("/feedback")
def feedback(url: str, label: int):
    if not url:
        raise HTTPException(status_code=400, detail="Empty URL")

    if label not in [0, 1]:
        raise HTTPException(status_code=400, detail="Label must be 0 or 1")

    save_feedback(url, label)

    return {"status": "saved"}
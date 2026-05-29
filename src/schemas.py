from pydantic import BaseModel, Field

class PredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096)

class PredictResponse(BaseModel):
    url: str
    is_phishing: int
    prob_phishing: float
    anomaly_score: float
    reason: str  # supervised | anomaly | both | none
    p_threshold: float
    a_threshold: float
    model_version: str | None = None
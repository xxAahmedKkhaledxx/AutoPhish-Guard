# AutoPhish-Guard 🛡️

A hybrid phishing URL detection system combining supervised 
machine learning and unsupervised anomaly detection with a 
Chrome extension for real-time proactive blocking.

## Features
- Hybrid model: LightGBM + Isolation Forest
- 40 engineered URL features
- Proactive blocking via Chrome extension (before page loads)
- Automated retraining pipeline (OpenPhish + Tranco)
- FastAPI REST API with Swagger UI
- Docker support

## Results
| Metric | Value |
|--------|-------|
| Test F1 | 0.9885 |
| CV F1 (5-fold) | 0.9645 |
| Precision | 0.9885 |
| Recall | 0.9885 |
| Dataset balance | 1:1 (433 each) |

## How to Run

### 1. Install dependencies
pip install -r requirements.txt

### 2. Run the pipeline (download data + retrain)
python src/pipeline.py

### 3. Start the API server
python -m uvicorn src.app:app --reload --host 0.0.0.0 --port 8000

### 4. Open Swagger UI
http://127.0.0.1:8000/docs

### 5. Load the Chrome extension
- Open chrome://extensions
- Enable Developer Mode
- Click Load unpacked
- Select the extension folder

## Docker
docker build -t autophish-guard .
docker run -p 8000:8000 autophish-guard

## Project Structure
AutoPhish-Guard/
├── data/
├── models/
│   ├── lgbm_supervised.joblib
│   ├── isoforest_anomaly.joblib
│   └── hybrid_config.json
├── src/
│   ├── app.py
│   ├── predictor.py
│   ├── features.py
│   ├── retrain.py
│   └── pipeline.py
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── warning.html
│   └── warning.js
├── Dockerfile
├── requirements.txt
└── README.md

## Tech Stack
- Python 3.11
- LightGBM
- scikit-learn (Isolation Forest)
- FastAPI + Uvicorn
- Chrome Extension (Manifest V3)
- Docker

## Supervisor
Dr. Ramy Said — Arab Open University, Egypt Branch
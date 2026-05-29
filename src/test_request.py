import requests
import sys

print("✅ test_request.py started")
print("Python:", sys.executable)

API = "http://127.0.0.1:8000/predict"

tests = [
    "https://www.google.com",
    "https://example.com/login?verify=1",
    "http://secure-login.verify-account-update.com/login?session=123",
]

for u in tests:
    print("\n---")
    print("Sending:", u)
    try:
        r = requests.post(API, json={"url": u}, timeout=10)
        print("Status:", r.status_code)
        print("Response text:", r.text)
    except Exception as e:
        print("❌ Request failed:", repr(e))

print("\n✅ test_request.py finished")
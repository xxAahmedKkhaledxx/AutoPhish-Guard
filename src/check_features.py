print("✅ check_features.py started")

from .features import url_to_features

test_url = "https://example.com/login?verify=1"
x = url_to_features(test_url)

print("URL:", test_url)
print("Feature shape:", x.shape)
print("Dense:", x.toarray())
print("✅ check_features.py finished")
from features import url_to_features

urls = [
    "https://google.com",
    "http://login-secure-paypal.com",
    "https://facebook.com",
    "http://free-gift-card.xyz"
]

for u in urls:
    print(u)
    print(url_to_features(u))
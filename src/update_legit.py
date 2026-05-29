import pandas as pd
import requests
import zipfile
import io
import os
import random

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OUTPUT_PATH = "data/new_legit.csv"

# Realistic legit URL patterns with paths, params, subdomains
LEGIT_PATH_TEMPLATES = [
    "",                                    # root
    "/",
    "/login",
    "/signin",
    "/account",
    "/account/settings",
    "/account/security",
    "/profile",
    "/dashboard",
    "/search?q=test",
    "/search?q=hello&page=2",
    "/products/item-123",
    "/products?category=electronics&sort=price",
    "/blog/how-to-get-started",
    "/help/faq",
    "/help/contact-us",
    "/support/ticket/12345",
    "/news/article-title-here",
    "/about",
    "/pricing",
    "/checkout?step=1",
    "/cart",
    "/orders/ORD-20240315-789",
    "/verify-email?token=abc123def456",
    "/reset-password?token=xyz789",
    "/api/v1/users/me",
    "/static/js/main.bundle.js",
    "/cdn/images/logo.png",
    "/en/login",
    "/en-us/account",
]

LEGIT_SUBDOMAINS = [
    "",          # no subdomain
    "www",
    "mail",
    "accounts",
    "login",
    "secure",
    "app",
    "my",
    "portal",
    "support",
    "help",
    "blog",
    "shop",
    "store",
    "api",
    "cdn",
    "static",
    "docs",
    "developer",
    "m",         # mobile
]


def generate_legit_urls(domains: list, target: int) -> list:
    """
    For each domain, generate several URL variants with different
    subdomains and paths so the legit class has structural diversity.
    """
    random.seed(42)
    urls = []

    # Always add the bare root first
    for domain in domains:
        urls.append(f"https://{domain}")

    # Then add variants until we hit target
    domains_cycle = domains * (target // len(domains) + 2)
    random.shuffle(domains_cycle)

    for domain in domains_cycle:
        if len(urls) >= target:
            break
        subdomain = random.choice(LEGIT_SUBDOMAINS)
        path = random.choice(LEGIT_PATH_TEMPLATES)
        if subdomain and subdomain != "":
            full_url = f"https://{subdomain}.{domain}{path}"
        else:
            full_url = f"https://{domain}{path}"
        urls.append(full_url)

    return list(dict.fromkeys(urls))[:target]  # deduplicate, keep order


def update():
    print("Downloading Tranco top-1m list...")
    try:
        resp = requests.get(TRANCO_URL, timeout=60)
        resp.raise_for_status()

        z = zipfile.ZipFile(io.BytesIO(resp.content))
        csv_name = z.namelist()[0]

        with z.open(csv_name) as f:
            df = pd.read_csv(f, header=None, names=["rank", "domain"])

        # Use ranks 11–3000 to avoid duplicating seed file's top-10
        domains = df[df["rank"].between(11, 3000)]["domain"].tolist()
        print(f"  Got {len(domains)} base domains from Tranco")

        # Generate 6000 structurally diverse legit URLs
        urls = generate_legit_urls(domains, target=6000)
        result_df = pd.DataFrame({"url": urls, "label": 0})

        os.makedirs("data", exist_ok=True)
        result_df.to_csv(OUTPUT_PATH, index=False)
        print(f"Legit dataset updated: {len(result_df)} URLs → {OUTPUT_PATH}")

    except Exception as e:
        print(f"[ERROR] Failed to update legit dataset: {e}")
        print("Keeping existing new_legit.csv if it exists.")


if __name__ == "__main__":
    update()
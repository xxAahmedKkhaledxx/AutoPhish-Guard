import re
import math
import string
from urllib.parse import urlparse, parse_qs
import numpy as np
from scipy import sparse

# ── Lookup sets ─────────────────────────────────────────────────────────────

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account", "bank", "free",
    "confirm", "signin", "password", "invoice", "billing", "alert",
    "suspend", "unusual", "validate", "authentication", "authorize",
    "wallet", "crypto", "reward", "prize", "winner", "claim", "gift",
    "lucky", "urgent", "limited", "expire", "click", "here", "redirect",
    "support", "helpdesk", "service", "checkout", "cart", "pay",
    "refund", "transaction", "access", "portal", "manage", "recovery",
}

SUSPICIOUS_TLDS = {
    "xyz", "ru", "click", "info", "top", "gq", "tk", "ml", "cf",
    "ga", "pw", "cc", "biz", "su", "ws", "name", "mobi", "asia",
    "vip", "live", "online", "site", "web", "fun", "shop", "store",
    "cyou",
}

TRUSTED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "facebook", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "github", "dropbox",
    "adobe", "yahoo", "bing", "outlook", "office", "windows", "azure",
    "gmail", "youtube", "whatsapp", "telegram", "spotify", "uber",
    "ebay", "walmart", "chase", "bankofamerica", "wellsfargo", "citibank",
}

TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "meta.com", "paypal.com", "netflix.com",
    "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "github.com", "dropbox.com", "adobe.com", "yahoo.com",
    "bing.com", "outlook.com", "office.com", "live.com",
    "youtube.com", "whatsapp.com", "telegram.org", "spotify.com",
    "uber.com", "ebay.com", "walmart.com", "chase.com",
    "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "reddit.com", "wikipedia.org", "stackoverflow.com",
    "zoom.us", "slack.com", "discord.com", "twitch.tv",
    "pinterest.com", "tumblr.com", "medium.com", "quora.com",
    "salesforce.com", "oracle.com", "ibm.com", "intel.com",
    "nvidia.com", "cisco.com", "vmware.com", "stripe.com",
    "shopify.com", "wordpress.com", "cloudflare.com", "amazonaws.com",
    "azure.com", "googleapis.com", "gstatic.com", "steamcommunity.com",
    "steampowered.com", "epicgames.com", "roblox.com", "twitch.tv",
}

FREE_HOSTING = {
    "blogspot", "wordpress", "wixsite", "weebly", "webflow", "godaddysites",
    "github.io", "netlify", "vercel", "pages.dev", "workers.dev",
    "000webhostapp", "freehostia", "bravesites", "yolasite", "jimdo",
    "tumblr", "site123", "strikingly", "replit", "glitch", "pythonanywhere",
    "firebaseapp", "web.app", "framer", "carrd", "arweave", "ipfs",
    "dweb.link", "pinmeapi", "wasmer", "duckdns",
}

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HEX_PATH_RE = re.compile(r"[0-9a-f]{16,}", re.I)
UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I
)


# ── Helpers ──────────────────────────────────────────────────────────────────

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return float(-sum((c / n) * math.log2(c / n) for c in counts.values()))


def has_ip(host: str) -> int:
    if not host:
        return 0
    if IPV4_RE.match(host.strip()):
        parts = host.split(".")
        if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return 1
    return 0


def digit_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(ch.isdigit() for ch in s) / max(len(s), 1)


def consonant_ratio(s: str) -> float:
    if not s:
        return 0.0
    consonants = sum(1 for ch in s.lower() if ch in "bcdfghjklmnpqrstvwxyz")
    letters = sum(1 for ch in s if ch.isalpha())
    return consonants / max(letters, 1)


def get_registered_domain(host: str):
    if not host or has_ip(host):
        return "", host, ""
    parts = host.split(".")
    if len(parts) == 1:
        return "", host, ""
    tld = parts[-1]
    two_part = {"co", "com", "org", "net", "gov", "ac", "edu"}
    if len(parts) >= 3 and parts[-2] in two_part:
        tld = parts[-2] + "." + parts[-1]
        reg_domain = parts[-3]
        subdomain = ".".join(parts[:-3])
    else:
        reg_domain = parts[-2]
        subdomain = ".".join(parts[:-2])
    return subdomain, reg_domain, tld


def brand_in_subdomain_or_path(subdomain: str, path: str,
                                reg_domain: str, tld: str) -> int:
    """
    Flags brand impersonation ONLY when a trusted brand name appears
    in the subdomain or path but the registered domain is NOT that brand.

    Correct:  paypal.account-verify.xyz  → subdomain=paypal, reg=account-verify → FLAG
    Correct:  www.facebook.com/login     → reg=facebook, brand==reg             → SAFE
    Correct:  accounts.google.com        → reg=google,   brand==reg             → SAFE
    """
    rd = reg_domain.lower()
    sd = subdomain.lower()
    pt = path.lower()

    for brand in TRUSTED_BRANDS:
        if brand == rd:
            # The registered domain IS the brand — this is legitimate
            continue
        # Brand appears in subdomain or path but reg domain is something else
        if brand in sd or brand in pt:
            return 1

    return 0


def is_free_hosting(host: str) -> int:
    h = host.lower()
    for fh in FREE_HOSTING:
        if fh in h:
            return 1
    return 0


def path_depth(path: str) -> int:
    return max(0, path.count("/") - 1)


def has_hex_token_in_path(path: str) -> int:
    return int(bool(HEX_PATH_RE.search(path)))


def has_uuid(url: str) -> int:
    return int(bool(UUID_RE.search(url)))


def query_param_count(query: str) -> int:
    if not query:
        return 0
    return len(parse_qs(query))


def longest_word_length(s: str) -> int:
    words = re.split(r"[^a-zA-Z0-9]", s)
    return max((len(w) for w in words if w), default=0)


def subdomain_count(subdomain: str) -> int:
    if not subdomain:
        return 0
    return subdomain.count(".") + 1


def hyphen_ratio(s: str) -> float:
    if not s:
        return 0.0
    return s.count("-") / max(len(s), 1)


def non_alpha_ratio(s: str) -> float:
    if not s:
        return 0.0
    non_alpha = sum(1 for ch in s if not ch.isalpha())
    return non_alpha / max(len(s), 1)


def keyword_ratio(text: str) -> float:
    if not text:
        return 0.0
    tokens = re.split(r"[^a-zA-Z]", text.lower())
    tokens = [t for t in tokens if len(t) > 2]
    if not tokens:
        return 0.0
    hits = sum(1 for t in tokens for k in SUSPICIOUS_KEYWORDS if k in t)
    return hits / len(tokens)


def has_brand_tld_mismatch(reg_domain: str, tld: str) -> int:
    """
    Brand name in registered domain but paired with suspicious TLD.
    e.g. paypal.xyz, amazon.ru, microsoft.click
    """
    rd = reg_domain.lower()
    for brand in TRUSTED_BRANDS:
        if brand in rd and tld.lower() in SUSPICIOUS_TLDS:
            return 1
    return 0


def count_unique_chars(s: str) -> int:
    return len(set(s.lower()))


def path_token_count(path: str) -> int:
    tokens = [t for t in re.split(r"[/\-_.]", path) if len(t) > 1]
    return len(tokens)


# ── Main ─────────────────────────────────────────────────────────────────────

def url_to_features(url: str) -> sparse.csr_matrix:
    """
    Returns a sparse row vector of shape (1, 40).
    All features are float32.
    """
    u = url.strip()
    parsed = urlparse(u if "://" in u else "http://" + u)

    scheme   = (parsed.scheme or "").lower()
    host     = (parsed.hostname or "").lower()
    path     = (parsed.path or "")
    query    = (parsed.query or "")
    full     = u

    subdomain, reg_domain, tld = get_registered_domain(host)

    # ── Group 1: Length features (5) ────────────────────────────
    f_url_len          = len(full)
    f_host_len         = len(host)
    f_path_len         = len(path)
    f_query_len        = len(query)
    f_reg_domain_len   = len(reg_domain)

    # ── Group 2: Count features (9) ─────────────────────────────
    f_num_dots         = full.count(".")
    f_num_hyphens      = full.count("-")
    f_num_at           = full.count("@")
    f_num_slash        = full.count("/")
    f_num_subdomains   = subdomain_count(subdomain)
    f_path_depth       = path_depth(path)
    f_query_params     = query_param_count(query)
    f_path_tokens      = path_token_count(path)
    f_unique_chars     = count_unique_chars(full)

    # ── Group 3: Boolean flags (7) ──────────────────────────────
    f_uses_https          = int(scheme == "https")
    f_host_is_ip          = has_ip(host)
    f_has_hex_token       = has_hex_token_in_path(path + query)
    f_has_uuid            = has_uuid(full)
    f_is_free_hosting     = is_free_hosting(host)
    f_brand_impersonation = brand_in_subdomain_or_path(
                                subdomain, path, reg_domain, tld)
    f_suspicious_tld      = int(tld.lower() in SUSPICIOUS_TLDS)

    # ── Group 4: Ratio / statistical features (12) ──────────────
    f_digit_ratio_url    = digit_ratio(full)
    f_digit_ratio_host   = digit_ratio(host)
    f_digit_ratio_domain = digit_ratio(reg_domain)
    f_consonant_ratio    = consonant_ratio(reg_domain)
    f_hyphen_ratio       = hyphen_ratio(full)
    f_non_alpha_domain   = non_alpha_ratio(reg_domain)
    f_entropy_url        = shannon_entropy(full)
    f_entropy_host       = shannon_entropy(host)
    f_entropy_path       = shannon_entropy(path)
    f_entropy_domain     = shannon_entropy(reg_domain)
    f_kw_density         = keyword_ratio(full)
    f_brand_tld_mismatch = has_brand_tld_mismatch(reg_domain, tld)

    # ── Group 5: Keyword counts (7) ─────────────────────────────
    f_kw_count           = sum(1 for k in SUSPICIOUS_KEYWORDS if k in full.lower())
    f_kw_in_domain       = sum(1 for k in SUSPICIOUS_KEYWORDS
                               if k in (reg_domain + subdomain).lower())
    f_kw_in_path         = sum(1 for k in SUSPICIOUS_KEYWORDS if k in path.lower())
    f_tld_len            = len(tld)
    f_domain_digit_count = sum(ch.isdigit() for ch in reg_domain)
    f_domain_hyphen_count = reg_domain.count("-")
    f_longest_word       = longest_word_length(host)

    # ── Assemble (40 features) ───────────────────────────────────
    feats = np.array([
        # Group 1 – lengths (5)
        f_url_len, f_host_len, f_path_len, f_query_len, f_reg_domain_len,
        # Group 2 – counts (9)
        f_num_dots, f_num_hyphens, f_num_at, f_num_slash,
        f_num_subdomains, f_path_depth, f_query_params,
        f_path_tokens, f_unique_chars,
        # Group 3 – boolean (7)
        f_uses_https, f_host_is_ip, f_has_hex_token, f_has_uuid,
        f_is_free_hosting, f_brand_impersonation, f_suspicious_tld,
        # Group 4 – ratios (12)
        f_digit_ratio_url, f_digit_ratio_host, f_digit_ratio_domain,
        f_consonant_ratio, f_hyphen_ratio, f_non_alpha_domain,
        f_entropy_url, f_entropy_host, f_entropy_path, f_entropy_domain,
        f_kw_density, f_brand_tld_mismatch,
        # Group 5 – keyword/misc (7)
        f_kw_count, f_kw_in_domain, f_kw_in_path,
        f_tld_len, f_domain_digit_count, f_domain_hyphen_count, f_longest_word,
    ], dtype=np.float32).reshape(1, -1)

    return sparse.csr_matrix(feats)
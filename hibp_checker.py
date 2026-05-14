"""
Have I Been Pwned (HIBP) Checker
---------------------------------
Checks if an email or password has appeared in known data breaches.

Uses k-anonymity model for passwords — your full password is NEVER sent
over the network. Only the first 5 characters of its SHA-1 hash are sent.

APIs used:
  - Breached accounts : https://haveibeenpwned.com/api/v3/breachedaccount/{email}
  - Pwned passwords   : https://api.pwnedpasswords.com/range/{hash_prefix}
"""

import hashlib
import sys
import time
import requests

# ── Constants ────────────────────────────────────────────────────────────────

PWNED_PASSWORDS_URL = "https://api.pwnedpasswords.com/range/"
HIBP_BREACHES_URL   = "https://haveibeenpwned.com/api/v3/breachedaccount/"

# HIBP requires a user-agent header for the breached-account endpoint
HEADERS = {"User-Agent": "HIBP-Checker-Portfolio-Project/1.0"}

# ── Password check (k-anonymity) ─────────────────────────────────────────────

def sha1_hash(password: str) -> str:
    """Return the uppercase SHA-1 hex digest of a password string."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_password_pwned(password: str) -> int:
    """
    Check how many times a password appeared in known breaches.

    How k-anonymity works:
      1. We hash the password with SHA-1  →  e.g. "5BAA61..."
      2. We send only the FIRST 5 CHARS   →  "5BAA6"
      3. The API returns all hashes starting with those 5 chars
      4. We search the response locally for our FULL hash suffix
      5. If found, the number after the colon is the breach count

    The API never sees your full hash, let alone your real password.

    Returns:
        int — number of times seen in breaches (0 means safe)
    """
    full_hash   = sha1_hash(password)
    prefix      = full_hash[:5]   # sent to API
    suffix      = full_hash[5:]   # checked locally

    try:
        response = requests.get(PWNED_PASSWORDS_URL + prefix, timeout=10)
        response.raise_for_status()
    except requests.RequestException as e:
        print(f"[ERROR] Could not reach HIBP Passwords API: {e}")
        sys.exit(1)

    # Response format per line: "HASH_SUFFIX:COUNT"
    for line in response.text.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return int(count)

    return 0   # not found in any breach


# ── Email check ───────────────────────────────────────────────────────────────

def check_email_breached(email: str) -> list[dict]:
    """
    Fetch all breaches an email address appeared in.

    NOTE: The free HIBP API allows email checks without an API key but
    rate-limits to 1 request per 1500ms. We add a small delay below.

    Returns:
        list of breach dicts (Name, Domain, BreachDate, DataClasses, ...)
        Empty list if the email was not found in any breach.
    """
    url = HIBP_BREACHES_URL + email

    try:
        # Respect the rate limit (1 req / 1.5 s)
        time.sleep(1.6)
        response = requests.get(url, headers=HEADERS, timeout=10)
    except requests.RequestException as e:
        print(f"[ERROR] Could not reach HIBP Breaches API: {e}")
        sys.exit(1)

    if response.status_code == 404:
        return []   # 404 = "not found in any breach" (that's good!)

    if response.status_code == 429:
        print("[ERROR] Rate-limited by HIBP. Wait 1-2 minutes and try again.")
        sys.exit(1)

    if response.status_code != 200:
        print(f"[ERROR] Unexpected API response: {response.status_code}")
        sys.exit(1)

    return response.json()


# ── Result formatters ─────────────────────────────────────────────────────────

def _severity_label(count: int) -> str:
    """Return a coloured severity label for a password breach count."""
    if count == 0:
        return "✅  SAFE — not found in any known breach"
    if count < 100:
        return f"⚠️  LOW RISK  — seen {count:,} times"
    if count < 10_000:
        return f"🔶  MEDIUM RISK — seen {count:,} times"
    return f"🚨  HIGH RISK — seen {count:,} times — change this password NOW"


def display_password_result(count: int) -> None:
    print("\n" + "─" * 50)
    print("  PASSWORD CHECK RESULT")
    print("─" * 50)
    print(f"  {_severity_label(count)}")
    print("─" * 50)

    if count > 0:
        print("\n  Recommendation:")
        print("  → Use a password manager to generate a unique,")
        print("    random password (e.g. Bitwarden, KeePass).")
        print("  → Enable 2-factor authentication wherever possible.")


def display_email_result(email: str, breaches: list[dict]) -> None:
    print("\n" + "─" * 50)
    print("  EMAIL BREACH REPORT")
    print("─" * 50)

    if not breaches:
        print(f"  ✅  {email}")
        print("  Not found in any known data breach.")
        print("─" * 50)
        return

    print(f"  🚨  {email}")
    print(f"  Found in {len(breaches)} breach(es):\n")

    for i, breach in enumerate(breaches, 1):
        name         = breach.get("Name", "Unknown")
        domain       = breach.get("Domain", "N/A")
        date         = breach.get("BreachDate", "Unknown date")
        data_classes = breach.get("DataClasses", [])

        print(f"  {i}. {name}  ({domain})")
        print(f"     Date     : {date}")
        print(f"     Exposed  : {', '.join(data_classes)}")
        print()

    print("─" * 50)
    print("\n  Recommendation:")
    print("  → Change the password for every site listed above.")
    print("  → Check whether you reused that password elsewhere.")
    print("  → Enable 2FA on critical accounts (email, banking).")

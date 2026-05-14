# HIBP Credential Breach Checker

A privacy-preserving CLI tool that checks whether a password or email address
has appeared in known data breaches, using the
[Have I Been Pwned](https://haveibeenpwned.com/) API.

## Why this matters

Credential stuffing attacks — where stolen username/password pairs from one
breach are tried on other sites — account for billions of account takeovers
every year. This tool gives individuals an instant, private way to check
whether their credentials are already in attacker hands.

## Privacy design

Passwords are **never sent over the network**. The tool implements the
[k-anonymity model](https://haveibeenpwned.com/API/v3#PwnedPasswords):

1. The password is hashed with SHA-1 locally
2. Only the **first 5 characters** of the hash are sent to the API
3. The API returns all hashes matching that prefix (~500 results)
4. The full hash is compared **locally** — the API never sees it

```
Your password  →  SHA-1 hash  →  send first 5 chars only  →  compare locally
"hunter2"         F3BBBD...        "F3BBB"                     suffix match?
```

## Features

- Password breach check with k-anonymity (zero-knowledge)
- Email breach check with full breach detail (date, domain, exposed data types)
- Severity rating for passwords (safe / low / medium / high risk)
- Actionable recommendations for each result
- Clean CLI with interactive menu or direct flags

## Installation

```bash
git clone https://github.com/Abhishek212421/hibp-checker.git
cd hibp-checker
pip install requests
```

## Usage

```bash
# Interactive menu
python main.py

# Direct modes
python main.py --password
python main.py --email
```

## Example output

```
PASSWORD CHECK RESULT
──────────────────────────────────────────────────
  🚨  HIGH RISK — seen 3,861,493 times — change this password NOW

  Recommendation:
  → Use a password manager to generate a unique, random password
  → Enable 2-factor authentication wherever possible.
```

```
EMAIL BREACH REPORT
──────────────────────────────────────────────────
  🚨  user@example.com
  Found in 3 breach(es):

  1. Adobe  (adobe.com)
     Date     : 2013-10-04
     Exposed  : Email addresses, Password hints, Passwords, Usernames

  2. LinkedIn  (linkedin.com)
     Date     : 2012-05-05
     Exposed  : Email addresses, Passwords
```

## Project structure

```
hibp-checker/
├── hibp_checker.py   # Core logic — hashing, API calls, result formatting
├── main.py           # CLI entry point — argument parsing, user interaction
└── README.md
```

## API reference

| Endpoint | Purpose |
|---|---|
| `api.pwnedpasswords.com/range/{prefix}` | Password hash prefix lookup |
| `haveibeenpwned.com/api/v3/breachedaccount/{email}` | Email breach lookup |

## What I learned

- Implementing **k-anonymity** for privacy-preserving API queries
- Working with REST APIs and HTTP status codes in Python
- Using `hashlib` for SHA-1 hashing
- Designing a clean CLI with `argparse` and `getpass`
- Reading and parsing API responses safely with error handling

## Author

Built as part of a cybersecurity portfolio — [ABHISHEK], ECE Final Year

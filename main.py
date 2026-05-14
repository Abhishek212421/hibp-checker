"""
main.py — CLI entry point for the HIBP Checker

Usage:
    python main.py                  # interactive menu
    python main.py --password       # jump straight to password check
    python main.py --email          # jump straight to email check
"""

import argparse
import getpass
import sys
from hibp_checker import (
    check_password_pwned,
    check_email_breached,
    display_password_result,
    display_email_result,
)

BANNER = r"""
 _   _ ___ ____  ____   ____ _               _
| | | |_ _| __ )|  _ \ / ___| |__   ___  ___| | _____ _ __
| |_| || ||  _ \| |_) | |   | '_ \ / _ \/ __| |/ / _ \ '__|
|  _  || || |_) |  __/| |___| | | |  __/ (__|   <  __/ |
|_| |_|___|____/|_|    \____|_| |_|\___|\___|_|\_\___|_|

Have I Been Pwned — Credential Breach Checker
"""


def run_password_check() -> None:
    print("\nEnter the password to check.")
    print("(Input is hidden — it never leaves your machine)\n")

    # getpass hides the input in the terminal
    password = getpass.getpass("  Password: ")

    if not password.strip():
        print("[ERROR] No password entered.")
        return

    print("\n  Checking against HIBP database...")
    count = check_password_pwned(password)
    display_password_result(count)


def run_email_check() -> None:
    print("\nEnter the email address to check.\n")
    email = input("  Email: ").strip()

    if "@" not in email or "." not in email:
        print("[ERROR] That doesn't look like a valid email address.")
        return

    print("\n  Querying HIBP breach database...")
    breaches = check_email_breached(email)
    display_email_result(email, breaches)


def main() -> None:
    print(BANNER)

    parser = argparse.ArgumentParser(description="HIBP Credential Breach Checker")
    parser.add_argument("--password", action="store_true", help="Check a password")
    parser.add_argument("--email",    action="store_true", help="Check an email address")
    args = parser.parse_args()

    # If a flag was passed, run that mode directly
    if args.password:
        run_password_check()
        return
    if args.email:
        run_email_check()
        return

    # Otherwise, show interactive menu
    print("  What would you like to check?\n")
    print("  [1]  Password")
    print("  [2]  Email address")
    print("  [q]  Quit\n")

    choice = input("  Enter choice: ").strip().lower()

    if choice == "1":
        run_password_check()
    elif choice == "2":
        run_email_check()
    elif choice == "q":
        print("\n  Bye!\n")
        sys.exit(0)
    else:
        print("\n  Invalid choice. Run again and enter 1, 2, or q.")


if __name__ == "__main__":
    main()

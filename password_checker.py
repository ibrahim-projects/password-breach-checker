"""Password Strength & Breach Checker.

Scores a password's strength (entropy, character variety, common patterns)
and checks whether it appears in known data breaches using the
Have I Been Pwned "Pwned Passwords" API with k-anonymity:
only the first 5 characters of the password's SHA-1 hash are sent,
so the password itself never leaves your computer.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import math
import re
import sys
from dataclasses import asdict, dataclass, field

import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "password-breach-checker (educational security tool)"

# A small list of very common passwords and base words.
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "abc123",
    "password1", "111111", "123123", "1234567", "admin", "letmein", "welcome",
    "monkey", "dragon", "iloveyou", "sunshine", "football", "baseball", "master",
    "shadow", "superman", "princess", "trustno1", "qwerty123", "000000", "654321",
    "login", "passw0rd", "starwars", "hello", "freedom", "whatever", "pakistan",
    "cricket", "computer", "internet", "secret", "summer", "winter",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})

# Guess rates used for rough crack-time estimates.
ONLINE_GUESSES_PER_SEC = 10 / 3600  # throttled online login: ~10 guesses per hour
OFFLINE_FAST_GUESSES_PER_SEC = 1e10  # offline attack on a fast hash (e.g. unsalted SHA-1) with a GPU rig
OFFLINE_SLOW_GUESSES_PER_SEC = 1e4   # offline attack on a slow hash (bcrypt / Argon2)


@dataclass
class StrengthReport:
    length: int
    char_classes: list[str]
    entropy_bits: float
    score: int  # 0 (very weak) .. 4 (very strong)
    rating: str
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    crack_time: dict[str, str] = field(default_factory=dict)


@dataclass
class BreachReport:
    checked: bool
    breached: bool = False
    count: int = 0
    error: str = ""


def _humanize_seconds(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("century", 3153600000), ("year", 31536000), ("month", 2592000), ("day", 86400),
             ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "century" and value > 1000:
                return "more than 1,000 centuries"
            plural = "centuries" if name == "century" else name + "s"
            return f"about {value:,.0f} {name if round(value) == 1 else plural}"
    return "instantly"


def _has_sequence(pw: str, run: int = 4) -> bool:
    """True if the password contains an ascending/descending run like 'abcd' or '4321'."""
    low = pw.lower()
    for i in range(len(low) - run + 1):
        chunk = low[i:i + run]
        diffs = {ord(chunk[j + 1]) - ord(chunk[j]) for j in range(run - 1)}
        if diffs in ({1}, {-1}):
            return True
    return False


def _has_keyboard_walk(pw: str, run: int = 4) -> bool:
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - run + 1):
            piece = row[i:i + run]
            if piece in low or piece[::-1] in low:
                return True
    return False


def analyze_strength(password: str) -> StrengthReport:
    classes = []
    pool = 0
    if re.search(r"[a-z]", password):
        classes.append("lowercase"); pool += 26
    if re.search(r"[A-Z]", password):
        classes.append("uppercase"); pool += 26
    if re.search(r"\d", password):
        classes.append("digits"); pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        classes.append("symbols"); pool += 33

    entropy = len(password) * math.log2(pool) if pool else 0.0
    issues: list[str] = []
    suggestions: list[str] = []

    low = password.lower()
    base = re.sub(r"[\d\W_]+$", "", low)  # strip trailing digits/symbols: "password123!" -> "password"
    candidates = {low, base, low.translate(LEET_MAP), base.translate(LEET_MAP)}
    if candidates & COMMON_PASSWORDS:
        issues.append("It is (or is based on) a very common password.")
        entropy = min(entropy, 10.0)
    if re.search(r"(.)\1\1", password):
        issues.append("It repeats the same character 3+ times in a row.")
        entropy *= 0.8
    if _has_sequence(password):
        issues.append("It contains a sequence like 'abcd' or '1234'.")
        entropy *= 0.8
    if _has_keyboard_walk(password):
        issues.append("It contains a keyboard pattern like 'qwerty' or 'asdf'.")
        entropy *= 0.8
    if re.search(r"(19|20)\d{2}", password):
        issues.append("It contains what looks like a year.")
        entropy *= 0.9
    if len(password) < 12:
        issues.append(f"It is short ({len(password)} characters).")

    if len(password) < 14:
        suggestions.append("Use at least 14 characters; a passphrase of 4+ random words works well.")
    if len(classes) < 3:
        suggestions.append("Mix uppercase, lowercase, digits and symbols.")
    if issues:
        suggestions.append("Avoid common words, patterns, names and dates.")
    suggestions.append("Use a unique password for every site and store them in a password manager.")
    suggestions.append("Turn on multi-factor authentication wherever possible.")

    if entropy < 28:
        score, rating = 0, "Very weak"
    elif entropy < 36:
        score, rating = 1, "Weak"
    elif entropy < 60:
        score, rating = 2, "Fair"
    elif entropy < 80:
        score, rating = 3, "Strong"
    else:
        score, rating = 4, "Very strong"

    guesses = 2 ** entropy / 2  # on average, half the space is searched
    crack_time = {
        "online_throttled": _humanize_seconds(guesses / ONLINE_GUESSES_PER_SEC),
        "offline_slow_hash": _humanize_seconds(guesses / OFFLINE_SLOW_GUESSES_PER_SEC),
        "offline_fast_hash": _humanize_seconds(guesses / OFFLINE_FAST_GUESSES_PER_SEC),
    }
    return StrengthReport(len(password), classes, round(entropy, 1), score, rating, issues, suggestions, crack_time)


def check_breach(password: str, timeout: float = 10.0) -> BreachReport:
    """Check the password against HIBP Pwned Passwords using k-anonymity."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(
            HIBP_RANGE_URL.format(prefix=prefix),
            headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
            timeout=timeout,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        return BreachReport(checked=False, error=f"Breach check unavailable: {exc}")

    for line in resp.text.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip() == suffix:
            n = int(count.strip() or 0)
            if n > 0:  # padding entries have a count of 0
                return BreachReport(checked=True, breached=True, count=n)
    return BreachReport(checked=True, breached=False, count=0)


def _print_report(strength: StrengthReport, breach: BreachReport | None) -> None:
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
    except ImportError:  # plain-text fallback
        print(json.dumps({"strength": asdict(strength), "breach": asdict(breach) if breach else None}, indent=2))
        return

    console = Console()
    colors = ["red", "red", "yellow", "green", "bright_green"]
    color = colors[strength.score]
    bar = "█" * (strength.score + 1) + "░" * (4 - strength.score)

    table = Table(show_header=False, box=None)
    table.add_row("Rating", f"[bold {color}]{strength.rating}[/]  {bar}  ({strength.score}/4)")
    table.add_row("Length", str(strength.length))
    table.add_row("Character types", ", ".join(strength.char_classes) or "none")
    table.add_row("Estimated entropy", f"{strength.entropy_bits} bits")
    table.add_row("Crack time (online, throttled)", strength.crack_time["online_throttled"])
    table.add_row("Crack time (offline, bcrypt)", strength.crack_time["offline_slow_hash"])
    table.add_row("Crack time (offline, fast hash)", strength.crack_time["offline_fast_hash"])
    console.print(Panel(table, title="Password strength", border_style=color))

    if breach is not None:
        if not breach.checked:
            console.print(Panel(breach.error, title="Breach check", border_style="yellow"))
        elif breach.breached:
            console.print(Panel(
                f"[bold red]Found in {breach.count:,} known breach records.[/]\n"
                "Do not use this password anywhere. Attackers try breached passwords first.",
                title="Breach check", border_style="red"))
        else:
            console.print(Panel("[green]Not found in the Pwned Passwords database.[/]\n"
                                "(This doesn't guarantee it's safe, only that it isn't in known breaches.)",
                                title="Breach check", border_style="green"))

    if strength.issues:
        console.print("[bold]Problems found:[/]")
        for issue in strength.issues:
            console.print(f"  [red]•[/] {issue}")
    console.print("[bold]Suggestions:[/]")
    for tip in strength.suggestions:
        console.print(f"  [cyan]•[/] {tip}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check password strength and whether it appeared in data breaches.")
    parser.add_argument("--password", help="Password to check (avoid: it may be saved in shell history). "
                                           "If omitted, you are prompted with hidden input.")
    parser.add_argument("--no-breach-check", action="store_true", help="Skip the online HIBP breach check.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    args = parser.parse_args(argv)

    password = args.password if args.password is not None else getpass.getpass("Password to check (hidden): ")
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2

    strength = analyze_strength(password)
    breach = None if args.no_breach_check else check_breach(password)

    if args.json:
        print(json.dumps({"strength": asdict(strength), "breach": asdict(breach) if breach else None}, indent=2))
    else:
        _print_report(strength, breach)
    return 1 if (breach and breach.breached) or strength.score < 2 else 0


if __name__ == "__main__":
    sys.exit(main())

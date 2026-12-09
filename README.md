# 🔐 Password Strength & Breach Checker

A command-line tool that rates how strong a password is **and** checks whether it has appeared in real-world data breaches, without ever sending the password over the internet.

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)

## Features

- **Strength scoring (0–4)** based on estimated entropy and character variety.
- **Pattern detection**: common passwords (including leetspeak like `P@ssw0rd`), repeated characters, sequences (`abcd`, `4321`), keyboard walks (`qwerty`, `asdf`) and years.
- **Crack-time estimates** for three attack scenarios: throttled online login, offline attack on bcrypt, and offline attack on a fast hash.
- **Breach check** against the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) Pwned Passwords database (900M+ leaked passwords).
- **Privacy by design (k-anonymity)**: only the first 5 characters of the password's SHA-1 hash are sent. Response padding is requested so even the response size reveals nothing.
- Hidden password prompt (no echo), coloured terminal report, or `--json` output for scripting.

## How the k-anonymity breach check works

```
password ──SHA-1──► 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
                    └─┬─┘└──────────────┬──────────────────┘
          sent to API: "5BAA6"     kept on your PC, compared locally
```

The API returns every leaked hash suffix that starts with `5BAA6` (hundreds of them). The tool checks locally whether your suffix is in that list, so the service never learns your password or even its full hash.

## Installation

```powershell
git clone https://github.com/ibrahim-projects/password-breach-checker.git
cd password-breach-checker
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

```powershell
# Recommended: hidden prompt, so the password isn't saved in shell history
python password_checker.py

# Skip the online check (fully offline)
python password_checker.py --no-breach-check

# JSON output
python password_checker.py --json
```

Exit codes: `0` = acceptable, `1` = weak or breached, `2` = no input.

### Sample output

```
┌──────────────────────── Password strength ────────────────────────┐
│  Rating                           Very weak  █░░░░  (0/4)         │
│  Length                           11                              │
│  Character types                  lowercase, digits               │
│  Crack time (offline, fast hash)  instantly                       │
└───────────────────────────────────────────────────────────────────┘
┌─────────────────────────── Breach check ──────────────────────────┐
│ Found in 2,266,677 known breach records.                          │
│ Do not use this password anywhere.                               │
└───────────────────────────────────────────────────────────────────┘
```

## Running the tests

```powershell
pytest -q
```

The tests mock the network, so they run offline. They also verify that only the 5-character hash prefix is ever sent.

## Limitations

- Entropy is an estimate. Real attackers use smart wordlists and rules, so treat the score as guidance, not a guarantee.
- "Not found in breaches" does not mean a password is safe. It only means it isn't in known leaks.

## Ethical use

This tool is meant for checking **your own** passwords and for education. Never use it to process other people's passwords without their consent.

## License

MIT — see [LICENSE](LICENSE).

#!/usr/bin/env python3
"""passforge — an offline password strength analyser and generator.

Scores a password by estimated entropy and the patterns attackers try
first (common passwords, sequences, repeats, keyboard walks, dates),
then generates strong passwords and passphrases. Everything runs
locally: no network calls, and nothing you type is stored or sent
anywhere.

Usage:
    python3 passforge.py check            # prompts, input stays hidden
    python3 passforge.py generate --length 20
    python3 passforge.py passphrase --words 5
"""

from __future__ import annotations

import argparse
import getpass
import json
import math
import re
import secrets
import string
import sys
from dataclasses import dataclass, field

# A small built-in list of passwords that appear at the top of every
# credential-stuffing run. Checked after stripping trailing digits and
# symbols and undoing common leetspeak, so "P@ssw0rd123!" still matches.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123",
    "zaq12wsx", "dragon", "sunshine", "princess", "letmein", "654321",
    "monkey", "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman",
    "asdfghjkl", "master", "hello", "freedom", "whatever", "qazwsx",
    "trustno1", "starwars", "football", "shadow", "michael", "cheese",
    "computer", "killer", "george", "samsung", "asdf", "charlie",
    "jordan", "tigger", "buster", "soccer", "hockey", "killer",
    "india", "mumbai", "delhi", "jaipur", "cricket", "sachin",
    "rahul", "priya", "anjali", "rohit", "virat", "dhoni", "krishna",
    "ganesh", "shiva", "welcome", "admin", "login", "passw0rd",
    "p@ssw0rd", "secret", "summer", "winter", "spring", "autumn",
}

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "qazwsxedc", "1qaz2wsx"]

# Word list for passphrases: short, concrete, easy to type and picture.
WORDS = """apple river stone tiger mango cloud forest ocean guitar silver
rocket garden planet window bridge castle desert eagle falcon harbor
island jungle kite lemon marble needle orange pencil quartz rabbit
saddle temple umbrella valley walnut yellow zephyr anchor beacon
candle dolphin ember feather glacier hammer ivory jacket koala
ladder magnet nectar orchard pebble quilt ribbon saffron turtle
velvet willow xenon yogurt zinnia almond breeze copper dune echo
flint granite hazel indigo jasmine kernel lotus meadow nutmeg opal
pepper quiver reed sunset tundra urchin violet whisper yarn zinc
atlas birch cedar delta elm fjord grove heron iris juniper kelp
linden mosaic nimbus onyx prairie quill rowan sorrel thistle umbra
verbena wren yarrow zircon acacia banyan cypress dahlia elder fig
ginkgo holly ilex jacaranda kapok laurel magnolia neem oleander
papaya quince raintree sandal teak upas vetiver wisteria yucca
zebra cobra python viper gecko iguana jaguar lemur meerkat narwhal
ocelot panda quokka rhino sloth tapir urchin vicuna wombat yak
""".split()


@dataclass
class Report:
    entropy_bits: float
    score: int  # 0 (very weak) .. 4 (very strong)
    findings: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return ["very weak", "weak", "fair", "strong", "very strong"][self.score]

    @property
    def crack_time(self) -> str:
        """Rough offline-cracking time at 10 billion guesses/second."""
        seconds = (2 ** self.entropy_bits) / 2 / 1e10
        for divisor, unit in [(1, "second"), (60, "minute"), (3600, "hour"),
                              (86400, "day"), (31557600, "year")]:
            if seconds < divisor * (60 if unit in ("second", "minute") else
                                    24 if unit == "hour" else
                                    365 if unit == "day" else 100):
                value = max(1, round(seconds / divisor))
                return f"about {value:,} {unit}{'s' if value != 1 else ''}"
        return "centuries"

    def to_dict(self) -> dict:
        return {"entropy_bits": round(self.entropy_bits, 1),
                "score": self.score, "label": self.label,
                "estimated_offline_crack_time": self.crack_time,
                "findings": self.findings}


def _charset_size(password: str) -> int:
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    if any(c.isspace() for c in password):
        size += 1
    if any(ord(c) > 127 for c in password):
        size += 100
    return max(size, 1)


def _normalise(password: str) -> str:
    """Undo the decorations people add to a weak base word.

    Strip trailing digits/symbols *before* undoing leetspeak, otherwise
    "P@ssw0rd123!" turns into "passwordl2e" and slips past the list.
    """
    base = re.sub(r"[^A-Za-z]+$", "", password)
    base = re.sub(r"^[^A-Za-z]+", "", base)
    return base.lower().translate(LEET)


def analyse(password: str) -> Report:
    findings: list[str] = []
    if not password:
        return Report(0.0, 0, ["Empty password."])

    entropy = len(password) * math.log2(_charset_size(password))

    base = _normalise(password)
    if password.lower() in COMMON_PASSWORDS or base in COMMON_PASSWORDS:
        entropy = min(entropy, 10)
        findings.append(
            "This is (or is decorated from) a very common password — "
            "it is among the first guesses in every attack.")

    if len(password) < 8:
        findings.append("Shorter than 8 characters.")
    elif len(password) < 12:
        findings.append("Length helps most: 12+ characters is a good floor.")

    classes = sum(bool(re.search(p, password)) for p in
                  (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes <= 2 and len(password) < 16:
        findings.append("Uses few character types (lower/upper/digit/symbol).")

    lowered = password.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            if row[i:i + 4] in lowered or row[i:i + 4][::-1] in lowered:
                findings.append("Contains a keyboard walk (e.g. qwerty, asdf).")
                entropy -= 8
                break
        else:
            continue
        break

    if re.search(r"(.)\1{2,}", password):
        findings.append("Repeats the same character three or more times.")
        entropy -= 6

    for seq in ("abcdefghijklmnopqrstuvwxyz", "0123456789"):
        if any(seq[i:i + 4] in lowered or seq[i:i + 4][::-1] in lowered
               for i in range(len(seq) - 3)):
            findings.append("Contains a sequence like abcd or 4321.")
            entropy -= 8
            break

    if re.search(r"(19|20)\d{2}", password):
        findings.append("Contains what looks like a year — attackers try "
                        "birthdays and anniversaries early.")
        entropy -= 6

    if re.search(r"^[A-Z][a-z]+\d{1,4}[!@#$]?$", password):
        findings.append("Follows the classic pattern Word + digits + symbol, "
                        "which cracking rules generate automatically.")
        entropy -= 10

    entropy = max(entropy, 0.0)
    score = (0 if entropy < 28 else 1 if entropy < 40 else
             2 if entropy < 60 else 3 if entropy < 90 else 4)
    if score >= 3 and not findings:
        findings.append("No common patterns found. Keep it unique to "
                        "this account and store it in a password manager.")
    return Report(entropy, score, findings)


def generate_password(length: int = 20, symbols: bool = True) -> str:
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += "!@#$%^&*-_=+"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        # Guarantee at least one of each class so site rules pass.
        if (any(c.islower() for c in candidate)
                and any(c.isupper() for c in candidate)
                and any(c.isdigit() for c in candidate)
                and (not symbols or any(c in "!@#$%^&*-_=+" for c in candidate))):
            return candidate


def generate_passphrase(words: int = 5, separator: str = "-") -> str:
    return separator.join(secrets.choice(WORDS) for _ in range(words))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline password strength analyser and generator")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check a password (prompted, hidden)")
    p_check.add_argument("--json", action="store_true")

    p_gen = sub.add_parser("generate", help="Generate a strong password")
    p_gen.add_argument("--length", type=int, default=20)
    p_gen.add_argument("--no-symbols", action="store_true")

    p_phrase = sub.add_parser("passphrase", help="Generate a passphrase")
    p_phrase.add_argument("--words", type=int, default=5)
    p_phrase.add_argument("--separator", default="-")

    args = parser.parse_args(argv)

    if args.command == "check":
        password = getpass.getpass("Password to check (hidden): ")
        report = analyse(password)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(f"Strength: {report.label} ({report.score}/4)")
            print(f"Entropy:  {report.entropy_bits:.1f} bits")
            print(f"Offline crack time at 10B guesses/sec: {report.crack_time}")
            for finding in report.findings:
                print(f"  - {finding}")
            print("\nNote: checked locally. Nothing was stored or sent anywhere.")
        return 0 if report.score >= 3 else 1

    if args.command == "generate":
        if args.length < 8:
            parser.error("--length must be at least 8")
        print(generate_password(args.length, symbols=not args.no_symbols))
        return 0

    if args.words < 3:
        parser.error("--words must be at least 3")
    phrase = generate_passphrase(args.words, args.separator)
    print(phrase)
    print(f"({args.words} words from a {len(WORDS)}-word list ≈ "
          f"{args.words * math.log2(len(WORDS)):.0f} bits of entropy)",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

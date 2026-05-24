"""
Password Strength Analyzer
--------------------------
A local-only password assessment module for educational and defensive use.

Security note: do not test real production passwords in shared systems,
screenshots, public demos, or deployed web instances.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import math
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, List, Optional, Dict, Any

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_COMMON_PASSWORDS = DATA_DIR / "common_passwords.txt"
HASH_BLOCKLIST_PATTERN = "rockyou_top_1m_sha1_part_*.txt"

KEYBOARD_PATTERNS = [
    "qwerty", "asdf", "zxcv", "qaz", "wsx", "1qaz", "2wsx",
    "password", "admin", "login", "welcome", "letmein",
]

LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"
})


@dataclass
class Finding:
    severity: str
    title: str
    detail: str


@dataclass
class PasswordAnalysis:
    score: int
    rating: str
    entropy_bits: float
    estimated_offline_crack_time: str
    length: int
    character_sets: List[str]
    findings: List[Finding]
    suggestions: List[str]
    breach_check: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["entropy_bits"] = round(self.entropy_bits, 2)
        return data


def sha1_upper(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", errors="ignore")).hexdigest().upper()


def load_common_passwords(path: Path = DEFAULT_COMMON_PASSWORDS) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def normalize_password(value: str) -> str:
    return value.lower().translate(LEET_MAP)


def character_sets(password: str) -> tuple[List[str], int]:
    sets: List[str] = []
    charspace = 0

    if re.search(r"[a-z]", password):
        sets.append("lowercase")
        charspace += 26
    if re.search(r"[A-Z]", password):
        sets.append("uppercase")
        charspace += 26
    if re.search(r"\d", password):
        sets.append("digits")
        charspace += 10
    if re.search(r"\s", password):
        sets.append("spaces")
        charspace += 1
    if re.search(r"[^A-Za-z0-9\s]", password):
        sets.append("symbols")
        charspace += 33
    if any(ord(ch) > 127 for ch in password):
        sets.append("unicode")
        charspace += 100

    return sets, max(charspace, 1)


def has_repeated_chars(password: str) -> bool:
    return bool(re.search(r"(.)\1{2,}", password))


def has_sequence(password: str, min_len: int = 4) -> bool:
    text = password.lower()
    sequences = "abcdefghijklmnopqrstuvwxyz"
    digits = "0123456789"

    for charset in (sequences, digits):
        for i in range(len(charset) - min_len + 1):
            seq = charset[i : i + min_len]
            if seq in text or seq[::-1] in text:
                return True
    return False


def has_keyboard_pattern(password: str) -> bool:
    text = password.lower()
    normalized = normalize_password(text)
    return any(pattern in text or pattern in normalized for pattern in KEYBOARD_PATTERNS)


def has_date_or_year(password: str) -> bool:
    return bool(re.search(r"(19\d{2}|20\d{2}|\d{1,2}[-_/]\d{1,2}[-_/]\d{2,4})", password))


def contains_personal_info(password: str, personal_inputs: Optional[Iterable[str]]) -> List[str]:
    if not personal_inputs:
        return []

    lowered = password.lower()
    matches = []
    for item in personal_inputs:
        cleaned = str(item).strip().lower()
        if len(cleaned) < 3:
            continue

        tokens = re.split(r"[^a-zA-Z0-9]+", cleaned)
        candidates = {cleaned, *[token for token in tokens if len(token) >= 3]}
        for candidate in candidates:
            if candidate and candidate in lowered:
                matches.append(candidate)
    return sorted(set(matches))


def common_password_hits(password: str, common_passwords: set[str]) -> List[str]:
    lowered = password.lower()
    normalized = normalize_password(password)
    hits = []

    if lowered in common_passwords or normalized in common_passwords:
        hits.append("exact common password match")

    for item in common_passwords:
        if len(item) >= 5 and (item in lowered or item in normalized):
            hits.append(item)
            if len(hits) >= 5:
                break
    return sorted(set(hits))


def check_hash_blocklist(password: str) -> Dict[str, Any]:
    """
    Checks password against split SHA-1 blocklist files in data/.

    Expected generated files:
    data/rockyou_top_1m_sha1_part_01.txt
    data/rockyou_top_1m_sha1_part_02.txt
    data/rockyou_top_1m_sha1_part_03.txt
    data/rockyou_top_1m_sha1_part_04.txt
    """
    part_files = sorted(DATA_DIR.glob(HASH_BLOCKLIST_PATTERN))

    if not part_files:
        return {
            "enabled": False,
            "found": False,
            "files_checked": 0,
            "hash_prefix": sha1_upper(password)[:8] if password else "",
            "message": "1M hash blocklist not found. Generate the SHA-1 files first."
        }

    target_hash = sha1_upper(password)

    for file_path in part_files:
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.strip().upper() == target_hash:
                    return {
                        "enabled": True,
                        "found": True,
                        "files_checked": len(part_files),
                        "hash_prefix": target_hash[:8],
                        "message": "Found in the 1M breached-password SHA-1 blocklist."
                    }

    return {
        "enabled": True,
        "found": False,
        "files_checked": len(part_files),
        "hash_prefix": target_hash[:8],
        "message": "Not found in the 1M breached-password SHA-1 blocklist."
    }


def format_seconds(seconds: float) -> str:
    if seconds < 1:
        return "less than 1 second"

    units = [
        (60, "second"),
        (60, "minute"),
        (24, "hour"),
        (365, "day"),
        (1000, "year"),
        (1000, "thousand years"),
        (1000, "million years"),
        (1000, "billion years"),
    ]

    value = seconds
    label = "second"
    for factor, next_label in units:
        if value < factor:
            break
        value /= factor
        label = next_label

    if label == "thousand years":
        return f"about {value:.1f} thousand years"
    if label == "million years":
        return f"about {value:.1f} million years"
    if label == "billion years":
        return f"about {value:.1f} billion years"

    rounded = round(value, 1)
    plural = "" if rounded == 1 else "s"
    return f"about {rounded:g} {label}{plural}"


def estimate_entropy(password: str, charspace: int) -> float:
    if not password:
        return 0.0
    return len(password) * math.log2(charspace)


def score_from_entropy(entropy: float) -> int:
    if entropy < 20:
        return 10
    if entropy < 35:
        return 25
    if entropy < 50:
        return 45
    if entropy < 65:
        return 62
    if entropy < 80:
        return 78
    return 90


def rating_from_score(score: int) -> str:
    if score < 25:
        return "Very Weak"
    if score < 45:
        return "Weak"
    if score < 65:
        return "Moderate"
    if score < 85:
        return "Strong"
    return "Very Strong"


def analyze_password(
    password: str,
    personal_inputs: Optional[Iterable[str]] = None,
    common_passwords: Optional[set[str]] = None,
) -> PasswordAnalysis:
    common_passwords = common_passwords if common_passwords is not None else load_common_passwords()
    findings: List[Finding] = []
    suggestions: List[str] = []

    sets, charspace = character_sets(password)
    entropy = estimate_entropy(password, charspace)
    score = score_from_entropy(entropy)
    breach_check = check_hash_blocklist(password)

    if not password:
        return PasswordAnalysis(
            score=0,
            rating="Very Weak",
            entropy_bits=0.0,
            estimated_offline_crack_time="instant",
            length=0,
            character_sets=[],
            findings=[Finding("high", "Empty password", "No password was provided.")],
            suggestions=["Enter a password or passphrase to analyze."],
            breach_check=breach_check,
        )

    if breach_check["found"]:
        score = min(score, 6)
        findings.append(Finding(
            "critical",
            "Breached-password hash match",
            "The SHA-1 hash of this password appears in the 1M breached-password-derived blocklist."
        ))
        suggestions.append("Do not use this password. It appears in a known breached-password-derived list.")
    elif not breach_check["enabled"]:
        findings.append(Finding(
            "info",
            "1M hash blocklist not enabled",
            "The generated SHA-1 blocklist files were not found, so only the built-in sample blocklist and pattern checks are active."
        ))

    if len(password) < 8:
        score -= 35
        findings.append(Finding("high", "Too short", "Passwords under 8 characters are easy to guess."))
        suggestions.append("Use at least 12 characters; 16+ is better for important accounts.")
    elif len(password) < 12:
        score -= 15
        findings.append(Finding("medium", "Could be longer", "The password is usable, but still short."))
        suggestions.append("Increase the length to 12-16+ characters or use a memorable passphrase.")
    elif len(password) >= 16:
        score += 8

    hits = common_password_hits(password, common_passwords)
    if hits:
        if "exact common password match" in hits:
            score = min(score, 8)
            findings.append(Finding("critical", "Common password", "This password appears in the built-in common-password blocklist."))
            suggestions.append("Avoid common passwords, even with small changes like numbers or symbols added.")
        else:
            score -= 28
            findings.append(Finding("high", "Contains common word/pattern", f"Detected common pattern(s): {', '.join(hits[:4])}."))
            suggestions.append("Avoid dictionary words, brand names, names, or predictable substitutions.")

    personal_hits = contains_personal_info(password, personal_inputs)
    if personal_hits:
        score -= 25
        findings.append(Finding("high", "Personal information detected", f"Password contains personal term(s): {', '.join(personal_hits[:4])}."))
        suggestions.append("Do not include your name, username, email, phone number, school, or company name.")

    if has_repeated_chars(password):
        score -= 10
        findings.append(Finding("medium", "Repeated characters", "Detected repeated characters such as aaa or 111."))
        suggestions.append("Avoid repeated characters; attackers test these patterns early.")

    if has_sequence(password):
        score -= 12
        findings.append(Finding("medium", "Sequential characters", "Detected sequences such as 1234, abcd, or reversed variants."))
        suggestions.append("Avoid simple sequences like 1234, qwerty, abcd, or their reversed versions.")

    if has_keyboard_pattern(password):
        score -= 12
        findings.append(Finding("medium", "Keyboard or predictable pattern", "Detected keyboard/common login patterns."))
        suggestions.append("Avoid keyboard walks such as qwerty, asdf, 1qaz, and predictable words like admin.")

    if has_date_or_year(password):
        score -= 8
        findings.append(Finding("low", "Date/year detected", "Detected a year or date-like pattern."))
        suggestions.append("Avoid birth years, graduation years, or easy-to-guess dates.")

    if len(sets) <= 1 and len(password) < 20:
        score -= 10
        findings.append(Finding("low", "Limited character variety", "The password uses only one main character type."))
        suggestions.append("For shorter passwords, add variety. For longer passwords, prefer a strong passphrase.")

    if not findings:
        findings.append(Finding("info", "No major issues detected", "No obvious common, repeated, sequential, breached-hash, or personal-info patterns were found."))
        suggestions.append("Good structure. Keep it unique and do not reuse it across accounts.")

    if len(password) >= 18 and not hits and not personal_hits and not breach_check["found"]:
        suggestions.append("This looks passphrase-friendly. A long unique phrase is usually easier to remember and safer than a short complex password.")

    suggestions.append("Use a password manager to generate and store unique passwords for each account.")
    suggestions = list(dict.fromkeys(suggestions))

    score = max(0, min(100, score))
    offline_seconds = (2 ** min(entropy, 140)) / 10_000_000_000  # rough 10B guesses/sec offline attack model

    return PasswordAnalysis(
        score=score,
        rating=rating_from_score(score),
        entropy_bits=entropy,
        estimated_offline_crack_time=format_seconds(offline_seconds),
        length=len(password),
        character_sets=sets,
        findings=findings,
        suggestions=suggestions,
        breach_check=breach_check,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Local password strength analyzer")
    parser.add_argument("--password", help="Password to analyze. Avoid this for real passwords because shell history may store it.")
    parser.add_argument("--interactive", action="store_true", help="Prompt for a password securely using hidden input.")
    parser.add_argument("--personal", nargs="*", default=[], help="Optional personal terms to check against, e.g. username email name.")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of a readable report.")
    args = parser.parse_args()

    password = args.password
    if args.interactive or password is None:
        password = getpass.getpass("Password to analyze: ")

    result = analyze_password(password, personal_inputs=args.personal)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return

    print(f"Rating: {result.rating} ({result.score}/100)")
    print(f"Length: {result.length}")
    print(f"Estimated entropy: {result.entropy_bits:.2f} bits")
    print(f"Estimated offline crack time: {result.estimated_offline_crack_time}")
    print(f"Character sets: {', '.join(result.character_sets) or 'none'}")
    print(f"Breach check: {result.breach_check['message']}")
    print("\nFindings:")
    for item in result.findings:
        print(f"- [{item.severity.upper()}] {item.title}: {item.detail}")
    print("\nSuggestions:")
    for item in result.suggestions:
        print(f"- {item}")


if __name__ == "__main__":
    main()

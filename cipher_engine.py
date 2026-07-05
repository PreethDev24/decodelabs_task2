"""
DecodeLabs Project 2 — Cryptographic Engine (Caesar Cipher)

Symmetric substitution cipher using ord/chr and modular arithmetic (% 26).
Includes analysis, file I/O, and brute-force key recovery.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# Standard English letter frequency weights (approximate %) for cryptanalysis
_ENGLISH_FREQ: dict[str, float] = {
    "E": 12.70, "T": 9.06, "A": 8.17, "O": 7.51, "I": 6.97,
    "N": 6.75, "S": 6.33, "H": 6.09, "R": 5.99, "D": 4.25,
    "L": 4.03, "C": 2.78, "U": 2.76, "M": 2.41, "W": 2.36,
    "F": 2.23, "G": 2.02, "Y": 1.97, "P": 1.93, "B": 1.29,
    "V": 0.98, "K": 0.77, "J": 0.15, "X": 0.15, "Q": 0.10, "Z": 0.07,
}


def normalize_key(key: int) -> int:
    """Map any integer key into the range 0–25."""
    return key % 26


def _shift_char(char: str, shift: int) -> str:
    """Shift a single alphabetic character; leave others unchanged."""
    if char.isupper():
        base = ord("A")
        return chr((ord(char) - base + shift) % 26 + base)
    if char.islower():
        base = ord("a")
        return chr((ord(char) - base + shift) % 26 + base)
    return char


def encrypt(plaintext: str, key: int) -> str:
    """Encrypt plaintext using Caesar cipher with the given key (shift)."""
    shift = normalize_key(key)
    return "".join(_shift_char(char, shift) for char in plaintext)


def decrypt(ciphertext: str, key: int) -> str:
    """Decrypt ciphertext using the same symmetric key (reverse shift)."""
    shift = normalize_key(key)
    return "".join(_shift_char(char, -shift) for char in ciphertext)


def verify_reversible(plaintext: str, key: int) -> bool:
    """Ensure encrypt → decrypt restores the original data."""
    return decrypt(encrypt(plaintext, key), key) == plaintext


def analyze_text(text: str) -> dict[str, int | float]:
    """Return basic statistics about alphabetic content in text."""
    letters = [c.upper() for c in text if c.isalpha()]
    total = len(letters)
    freq: dict[str, int] = {}
    for letter in letters:
        freq[letter] = freq.get(letter, 0) + 1

    return {
        "total_chars": len(text),
        "alphabetic_chars": total,
        "non_alphabetic_chars": len(text) - total,
        "alphabetic_ratio": round(total / len(text), 4) if text else 0.0,
        "unique_letters": len(freq),
        "letter_counts": freq,
    }


def score_english_likelihood(text: str) -> float:
    """Score how closely letter frequencies match English (higher = better)."""
    letters = [c.upper() for c in text if c.isalpha()]
    if not letters:
        return 0.0

    total = len(letters)
    score = 0.0
    for letter, count in _ENGLISH_FREQ.items():
        observed = sum(1 for c in letters if c == letter) / total * 100
        score += _ENGLISH_FREQ[letter] - abs(observed - _ENGLISH_FREQ[letter])
    return round(score, 2)


@dataclass(frozen=True)
class CrackResult:
    """Best-guess key recovery from ciphertext."""

    key: int
    plaintext: str
    score: float
    all_candidates: list[tuple[int, str, float]]


def crack_caesar(ciphertext: str, top_n: int = 5) -> CrackResult:
    """
    Attempt to recover the encryption key by trying all 26 shifts
    and ranking results by English letter-frequency similarity.
    """
    candidates: list[tuple[int, str, float]] = []
    for key in range(26):
        candidate = decrypt(ciphertext, key)
        candidates.append((key, candidate, score_english_likelihood(candidate)))

    candidates.sort(key=lambda item: item[2], reverse=True)
    best_key, best_text, best_score = candidates[0]
    return CrackResult(
        key=best_key,
        plaintext=best_text,
        score=best_score,
        all_candidates=candidates[:top_n],
    )


def shift_map(key: int) -> str:
    """Visualize how each uppercase letter maps under the given key."""
    shift = normalize_key(key)
    original = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    shifted = encrypt(original, shift)
    return f"  A-Z : {original}\n  ->  : {shifted}\n  Key : +{shift} (mod 26)"


@dataclass
class IPOResult:
    """Structured result of a full Input-Process-Output cycle."""

    plaintext: str
    key: int
    ciphertext: str
    decrypted: str
    integrity_ok: bool
    stats: dict[str, int | float]

    def summary_lines(self) -> list[str]:
        status = "PASS" if self.integrity_ok else "FAIL"
        return [
            "=" * 58,
            "  CRYPTOGRAPHIC ENGINE - Caesar Cipher (IPO Report)",
            "=" * 58,
            "",
            "  INPUT",
            f"    Plaintext          : {self.plaintext!r}",
            f"    Key (shift)        : {self.key}  ->  normalized: {normalize_key(self.key)}",
            f"    Alphabetic ratio   : {self.stats['alphabetic_ratio']:.1%}",
            "",
            "  PROCESS",
            "    Algorithm          : Caesar cipher (symmetric substitution)",
            "    Math               : chr((ord(c) - base + shift) % 26 + base)",
            "",
            shift_map(self.key),
            "",
            "  OUTPUT",
            f"    Encrypted          : {self.ciphertext!r}",
            f"    Decrypted          : {self.decrypted!r}",
            "",
            "  VERIFICATION",
            f"    Reversible         : {status}",
            f"    encrypt -> decrypt : {'Match' if self.integrity_ok else 'MISMATCH'}",
            "=" * 58,
        ]


def run_ipo_cycle(plaintext: str, key: int) -> IPOResult:
    """Execute the full IPO cycle and return structured results."""
    ciphertext = encrypt(plaintext, key)
    decrypted = decrypt(ciphertext, key)
    return IPOResult(
        plaintext=plaintext,
        key=key,
        ciphertext=ciphertext,
        decrypted=decrypted,
        integrity_ok=verify_reversible(plaintext, key),
        stats=analyze_text(plaintext),
    )


def print_ipo_report(plaintext: str, key: int) -> IPOResult:
    """Run IPO cycle and print a formatted report."""
    result = run_ipo_cycle(plaintext, key)
    print("\n".join(result.summary_lines()))
    if not result.integrity_ok:
        raise ValueError("Decryption did not restore original plaintext.")
    return result


def encrypt_file(input_path: str | Path, output_path: str | Path, key: int) -> Path:
    """Encrypt the contents of a text file."""
    src = Path(input_path)
    dst = Path(output_path)
    plaintext = src.read_text(encoding="utf-8")
    dst.write_text(encrypt(plaintext, key), encoding="utf-8")
    return dst


def decrypt_file(input_path: str | Path, output_path: str | Path, key: int) -> Path:
    """Decrypt the contents of a text file."""
    src = Path(input_path)
    dst = Path(output_path)
    ciphertext = src.read_text(encoding="utf-8")
    dst.write_text(decrypt(ciphertext, key), encoding="utf-8")
    return dst


# Curated edge-case vectors for automated quality showcase
EDGE_CASE_VECTORS: list[tuple[str, int, str]] = [
    ("", 5, "Empty string"),
    ("Zz", 1, "Alphabet wrap Z->A"),
    ("Hello, World! 123 @#$", 7, "Punctuation & symbols preserved"),
    ("Mixed CASE text", 13, "Mixed case (ROT13)"),
    ("The quick brown fox jumps over the lazy dog.", 3, "Pangram"),
    ("Key larger than alphabet", 104, "Key normalization (104 % 26 = 0)"),
    ("Negative key handling", -3, "Negative key (-3 == 23 mod 26)"),
]


def run_edge_case_showcase() -> bool:
    """Run all edge-case vectors and report pass/fail."""
    print("\n" + "=" * 58)
    print("  EDGE-CASE SHOWCASE")
    print("=" * 58)

    all_passed = True
    for text, key, label in EDGE_CASE_VECTORS:
        ok = verify_reversible(text, key)
        encrypted = encrypt(text, key)
        status = "PASS" if ok else "FAIL"
        print(f"\n  [{status}] {label}")
        print(f"       Input     : {text!r}")
        print(f"       Key       : {key}")
        print(f"       Encrypted : {encrypted!r}")
        if not ok:
            all_passed = False

    print("\n" + "-" * 58)
    print(f"  Overall: {'ALL PASSED' if all_passed else 'FAILURES DETECTED'}")
    print("=" * 58)
    return all_passed


def run_demo_suite() -> None:
    """Run default demo, edge cases, and a cryptanalysis example."""
    print_ipo_report("Hello, World! DecodeLabs 2026.", 3)

    run_edge_case_showcase()

    secret_message = "Khoor, Zruog! GhfrghOdev 2026."
    print("\n" + "=" * 58)
    print("  CRYPTANALYSIS DEMO (key unknown -> brute-force recovery)")
    print("=" * 58)
    print(f"\n  Intercepted ciphertext : {secret_message!r}")

    crack = crack_caesar(secret_message)
    print(f"\n  Recovered key          : {crack.key}")
    print(f"  Recovered plaintext    : {crack.plaintext!r}")
    print(f"  Confidence score       : {crack.score}")

    print("\n  Top candidate keys:")
    for rank, (key, text, score) in enumerate(crack.all_candidates, start=1):
        print(f"    {rank}. key={key:2d}  score={score:7.2f}  {text!r}")

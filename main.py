"""
Interactive CLI for the DecodeLabs Cryptographic Engine.

Run:  python main.py
      python main.py --demo
      python main.py --encrypt "Hello" --key 3
      python main.py --decrypt "Khoor" --key 3
      python main.py --crack "Khoor, Zruog!"
"""

from __future__ import annotations

import argparse
import sys

from cipher_engine import (
    crack_caesar,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
    normalize_key,
    print_ipo_report,
    run_demo_suite,
    run_edge_case_showcase,
    verify_reversible,
)


def _prompt(text: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{text}{suffix}: ").strip()
    return value or default


def _prompt_key(default: int = 3) -> int:
    raw = _prompt("Enter key (integer shift)", str(default))
    try:
        return int(raw)
    except ValueError:
        print(f"  Invalid key - using default shift of {default}.")
        return default


def menu_encrypt_decrypt(mode: str) -> None:
    label = "plaintext" if mode == "encrypt" else "ciphertext"
    text = _prompt(f"Enter {label}", "Hello, World!")
    key = _prompt_key()

    if mode == "encrypt":
        result = encrypt(text, key)
        print(f"\n  Encrypted ({normalize_key(key)}-shift): {result!r}")
        print(f"  Decrypted (verify)    : {decrypt(result, key)!r}")
    else:
        result = decrypt(text, key)
        print(f"\n  Decrypted ({normalize_key(key)}-shift): {result!r}")


def menu_ipo_cycle() -> None:
    text = _prompt("Enter plaintext", "Hello, World! DecodeLabs 2026.")
    key = _prompt_key(3)
    print()
    print_ipo_report(text, key)


def menu_file_ops(mode: str) -> None:
    src = _prompt("Source file path")
    dst = _prompt("Output file path")
    key = _prompt_key()

    try:
        if mode == "encrypt":
            out = encrypt_file(src, dst, key)
        else:
            out = decrypt_file(src, dst, key)
        print(f"\n  Written to: {out.resolve()}")
        content = out.read_text(encoding="utf-8")
        print(f"  Preview   : {content[:120]}{'...' if len(content) > 120 else ''}")
    except OSError as exc:
        print(f"\n  File error: {exc}")


def menu_crack() -> None:
    ciphertext = _prompt("Enter ciphertext to analyze", "Khoor, Zruog!")
    result = crack_caesar(ciphertext)

    print(f"\n  Most likely key       : {result.key}")
    print(f"  Recovered plaintext   : {result.plaintext!r}")
    print(f"  Confidence score      : {result.score}")
    print("\n  Top 5 candidates:")
    for rank, (key, text, score) in enumerate(result.all_candidates, start=1):
        marker = " (best)" if rank == 1 else ""
        print(f"    {rank}. key={key:2d}  score={score:7.2f}  {text!r}{marker}")


def menu_quick_verify() -> None:
    text = _prompt("Enter text to verify reversibility", "Test message!")
    key = _prompt_key(5)
    ok = verify_reversible(text, key)
    enc = encrypt(text, key)
    dec = decrypt(enc, key)
    print(f"\n  Encrypted : {enc!r}")
    print(f"  Decrypted : {dec!r}")
    print(f"  Integrity : {'PASS' if ok else 'FAIL'}")


def interactive_menu() -> None:
    actions = {
        "1": ("Full IPO cycle (encrypt + decrypt + verify)", menu_ipo_cycle),
        "2": ("Encrypt text", lambda: menu_encrypt_decrypt("encrypt")),
        "3": ("Decrypt text", lambda: menu_encrypt_decrypt("decrypt")),
        "4": ("Encrypt / decrypt a file", None),
        "5": ("Crack unknown key (cryptanalysis)", menu_crack),
        "6": ("Edge-case showcase", run_edge_case_showcase),
        "7": ("Run full demo suite", run_demo_suite),
        "8": ("Quick reversibility check", menu_quick_verify),
        "0": ("Exit", None),
    }

    while True:
        print("\n" + "=" * 58)
        print("  DecodeLabs Cryptographic Engine")
        print("=" * 58)
        for key, (label, _) in actions.items():
            print(f"  [{key}] {label}")

        choice = input("\nSelect option: ").strip()

        if choice == "0":
            print("\nGoodbye.")
            break
        if choice == "4":
            sub = input("  (e)ncrypt or (d)ecrypt file? ").strip().lower()
            if sub.startswith("e"):
                menu_file_ops("encrypt")
            elif sub.startswith("d"):
                menu_file_ops("decrypt")
            else:
                print("  Invalid choice.")
            continue

        action = actions.get(choice)
        if action and action[1]:
            print()
            action[1]()
        else:
            print("\n  Invalid option - try again.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DecodeLabs Project 2 — Caesar Cipher Cryptographic Engine",
    )
    parser.add_argument("--demo", action="store_true", help="Run full demo suite")
    parser.add_argument("--edge-cases", action="store_true", help="Run edge-case showcase")
    parser.add_argument("--encrypt", metavar="TEXT", help="Encrypt text and print result")
    parser.add_argument("--decrypt", metavar="TEXT", help="Decrypt text and print result")
    parser.add_argument("--crack", metavar="TEXT", help="Attempt key recovery on ciphertext")
    parser.add_argument("--key", type=int, default=3, help="Shift key (default: 3)")
    parser.add_argument("--file-in", metavar="PATH", help="Input file for file mode")
    parser.add_argument("--file-out", metavar="PATH", help="Output file for file mode")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        run_demo_suite()
        return 0
    if args.edge_cases:
        ok = run_edge_case_showcase()
        return 0 if ok else 1
    if args.encrypt is not None:
        print_ipo_report(args.encrypt, args.key)
        return 0
    if args.decrypt is not None:
        print(f"Decrypted: {decrypt(args.decrypt, args.key)!r}")
        return 0
    if args.crack is not None:
        result = crack_caesar(args.crack)
        print(f"Key: {result.key}  Plaintext: {result.plaintext!r}  Score: {result.score}")
        return 0
    if args.file_in and args.file_out:
        out = encrypt_file(args.file_in, args.file_out, args.key)
        print(f"Encrypted file written to: {out}")
        return 0

    interactive_menu()
    return 0


if __name__ == "__main__":
    sys.exit(main())

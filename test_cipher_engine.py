"""Quality verification tests for the cryptographic engine."""

from pathlib import Path

from cipher_engine import (
    analyze_text,
    crack_caesar,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
    normalize_key,
    run_edge_case_showcase,
    run_ipo_cycle,
    score_english_likelihood,
    verify_reversible,
    EDGE_CASE_VECTORS,
)


def test_basic_encrypt_decrypt():
    text = "ABC xyz"
    key = 5
    assert encrypt(text, key) == "FGH cde"
    assert decrypt(encrypt(text, key), key) == text


def test_alphabet_wrap():
    assert encrypt("Z", 1) == "A"
    assert encrypt("z", 1) == "a"
    assert decrypt("A", 1) == "Z"
    assert decrypt("a", 1) == "z"


def test_non_alphabetic_preserved():
    text = "Hello, World! 123 @#$"
    key = 7
    encrypted = encrypt(text, key)
    assert encrypted == "Olssv, Dvysk! 123 @#$"
    assert decrypt(encrypted, key) == text


def test_symmetric_key():
    text = "Symmetric Key Test"
    for key in (0, 13, 26, 100, -3):
        assert verify_reversible(text, key)


def test_empty_string():
    assert encrypt("", 5) == ""
    assert verify_reversible("", 5)


def test_normalize_key():
    assert normalize_key(3) == 3
    assert normalize_key(29) == 3
    assert normalize_key(-3) == 23


def test_negative_key_equivalence():
    text = "DecodeLabs"
    assert encrypt(text, -3) == encrypt(text, 23)
    assert verify_reversible(text, -3)
    assert decrypt(encrypt(text, 7), 7) == text


def test_analyze_text():
    stats = analyze_text("Hello, World!")
    assert stats["total_chars"] == 13
    assert stats["alphabetic_chars"] == 10
    assert stats["non_alphabetic_chars"] == 3


def test_ipo_cycle_structure():
    result = run_ipo_cycle("Test", 4)
    assert result.integrity_ok
    assert result.ciphertext == encrypt("Test", 4)
    assert result.decrypted == "Test"
    assert "VERIFICATION" in "\n".join(result.summary_lines())


def test_crack_caesar():
    original = "Hello, World! DecodeLabs 2026."
    key = 3
    ciphertext = encrypt(original, key)
    cracked = crack_caesar(ciphertext)
    assert cracked.key == key
    assert cracked.plaintext == original


def test_english_scoring():
    english = score_english_likelihood("The quick brown fox jumps over the lazy dog")
    gibberish = score_english_likelihood("Xqz mkdvp bwlnf ghc")
    assert english > gibberish


def test_edge_case_vectors():
    for text, key, _label in EDGE_CASE_VECTORS:
        assert verify_reversible(text, key), f"Failed: {text!r} key={key}"


def test_edge_case_showcase_returns_true():
    assert run_edge_case_showcase() is True


def test_file_encrypt_decrypt(tmp_path: Path):
    src = tmp_path / "plain.txt"
    enc = tmp_path / "secret.txt"
    dec = tmp_path / "restored.txt"

    src.write_text("Secret file content! 123", encoding="utf-8")
    encrypt_file(src, enc, 11)
    decrypt_file(enc, dec, 11)

    assert enc.read_text(encoding="utf-8") == encrypt("Secret file content! 123", 11)
    assert dec.read_text(encoding="utf-8") == "Secret file content! 123"


if __name__ == "__main__":
    import tempfile

    test_basic_encrypt_decrypt()
    test_alphabet_wrap()
    test_non_alphabetic_preserved()
    test_symmetric_key()
    test_empty_string()
    test_normalize_key()
    test_negative_key_equivalence()
    test_analyze_text()
    test_ipo_cycle_structure()
    test_crack_caesar()
    test_english_scoring()
    test_edge_case_vectors()
    test_edge_case_showcase_returns_true()

    with tempfile.TemporaryDirectory() as tmp:
        test_file_encrypt_decrypt(Path(tmp))

    print("All verification tests passed.")

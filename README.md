# DecodeLabs Project 2 — Encrypt / Decrypt

A Python Caesar cipher engine that encrypts and decrypts text using a symmetric key (shift value).

## What It Does

- Takes **plaintext** as input
- Applies a **Caesar cipher** with your key
- Outputs **ciphertext**, then decrypts it back to verify reversibility
- Preserves spaces, numbers, and punctuation (only letters are shifted)

## Requirements

- Python 3.8+

## Quick Start

```powershell
git clone https://github.com/PreethDev24/decodelabs_task2.git
cd decodelabs_task2
python main.py
```

Press Enter through the prompts to use the defaults, or type your own message and key.

## Other Commands

```powershell
# Full demo (IPO report, edge cases, key cracking)
python main.py --demo

# Encrypt / decrypt from the command line
python main.py --encrypt "Hello, World!" --key 3
python main.py --decrypt "Khoor, Zruog!" --key 3

# Try to recover the key from ciphertext
python main.py --crack "Khoor, Zruog!"

# Encrypt a file
python main.py --file-in sample_message.txt --file-out encrypted_message.txt --key 7

# Run tests
python test_cipher_engine.py
```

## Files

| File | Description |
|------|-------------|
| `cipher_engine.py` | Core encrypt/decrypt logic |
| `main.py` | Interactive menu and CLI |
| `test_cipher_engine.py` | Automated tests |
| `sample_message.txt` | Sample file for encryption demo |

## Example

```
Input:     Hello, World!
Key:       3
Encrypted: Khoor, Zruog!
Decrypted: Hello, World!
Verify:    PASS
```

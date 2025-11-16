#!/usr/bin/env python3
import re
import sys
import base64
import hashlib
import getpass
from typing import List, Optional

# Optional: pip install argon2-cffi bcrypt
try:
    from argon2 import PasswordHasher
    ARGON2_AVAILABLE = True
except Exception:
    ARGON2_AVAILABLE = False

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except Exception:
    BCRYPT_AVAILABLE = False

# ---------- Hash identification rules (regex + length/prefix heuristics) ----------
# Inspired by tools like hashID / Name-That-Hash [public rule-driven approach].

HASH_RULES = [
    (r"^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt (modular crypt)"),
    (r"^\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$", "Argon2 (PHC string)"),
    (r"^\$scrypt\$ln=\d+,r=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$", "scrypt (PHC string)"),
    (r"^\$pbkdf2-(sha1|sha256|sha512)\$\d+\$[A-Za-z0-9./]+\$[A-Za-z0-9./+=]+$", "PBKDF2 (modular)"),
    (r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$", "MD5-crypt (modular)"),
    (r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$", "SHA-256-crypt (modular)"),
    (r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$", "SHA-512-crypt (modular)"),
    (r"^{SSHA}[A-Za-z0-9+/=]+$", "SSHA (LDAP)"),
    (r"^{SHA}[A-Za-z0-9+/=]+$", "SHA (LDAP Base64)"),
    (r"^\$NT\$\S+$", "NT (modular)"),
    (r"^[a-fA-F0-9]{32}$", "MD5 / NTLM (32 hex)"),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 (40 hex)"),
    (r"^[a-fA-F0-9]{56}$", "SHA-224 (56 hex)"),
    (r"^[a-fA-F0-9]{64}$", "SHA-256 (64 hex)"),
    (r"^[a-fA-F0-9]{96}$", "SHA-384 (96 hex)"),
    (r"^[a-fA-F0-9]{128}$", "SHA-512 (128 hex)"),
    (r"^[A-Za-z0-9+/]{22}==$", "MD5 (Base64)"),
    (r"^[A-Za-z0-9+/]{27}=$", "SHA-1 (Base64)"),
    (r"^[A-Za-z0-9+/]{43}=$", "SHA-256 (Base64)"),
    (r"^[A-Za-z0-9+/]{86}==$", "SHA-512 (Base64)"),
]

def identify_hash(h: str) -> List[str]:
    h = h.strip()
    if not h:
        return []
    matches = []
    for pat, name in HASH_RULES:
        if re.fullmatch(pat, h):
            matches.append(name)
    # Strong prefix hints
    if h.startswith("$2a$") or h.startswith("$2b$") or h.startswith("$2y$"):
        if "bcrypt (modular crypt)" not in matches:
            matches.insert(0, "bcrypt (modular crypt)")
    if h.startswith("$argon2"):
        if "Argon2 (PHC string)" not in matches:
            matches.insert(0, "Argon2 (PHC string)")
    return matches

# ---------- Secure hashing (encoding) choices ----------
# Follows OWASP guidance: prefer Argon2id, then bcrypt; PBKDF2 as fallback [OWASP PSS].

def hash_argon2(plaintext: str) -> str:
    if not ARGON2_AVAILABLE:
        raise RuntimeError("argon2-cffi not installed. Run: pip install argon2-cffi")
    ph = PasswordHasher()  # reasonable defaults; tune per environment
    return ph.hash(plaintext)

def hash_bcrypt(plaintext: str) -> str:
    if not BCRYPT_AVAILABLE:
        raise RuntimeError("bcrypt not installed. Run: pip install bcrypt")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plaintext.encode("utf-8"), salt).decode("utf-8")

def hash_pbkdf2_sha256(plaintext: str, iterations: int = 200_000, salt_bytes: int = 16) -> str:
    import os
    salt = os.urandom(salt_bytes)
    dk = hashlib.pbkdf2_hmac("sha256", plaintext.encode("utf-8"), salt, iterations)
    b64_salt = base64.b64encode(salt).decode("ascii")
    b64_dk = base64.b64encode(dk).decode("ascii")
    return f"$pbkdf2-sha256${iterations}${b64_salt}${b64_dk}"

def hash_sha256_demo(plaintext: str) -> str:
    # For comparison/demo only; not for password storage.
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()

# ---------- UI helpers ----------

def input_int(prompt: str, valid: List[int], default: Optional[int] = None) -> int:
    while True:
        suffix = f" (default {default})" if default is not None else ""
        raw = input(f"{prompt}{suffix}: ").strip()
        if not raw and default is not None:
            return default
        try:
            val = int(raw)
        except ValueError:
            print(f"Enter a number: {', '.join(map(str, valid))}")
            continue
        if val in valid:
            return val
        print(f"Choose one of: {', '.join(map(str, valid))}")

def input_nonempty_password(prompt: str) -> str:
    while True:
        try:
            pw = getpass.getpass(prompt)
        except (KeyboardInterrupt, EOFError):
            print("\nCanceled.")
            sys.exit(0)
        if pw:
            return pw
        print("Empty input. Please type a non-empty value.")

def main_menu() -> int:
    print("\n=== Hash Identifier & Encoder ===")
    print("1) identify")
    print("2) encode")
    return input_int("Select option", [1, 2], default=1)

def identify_flow():
    print("\nPaste a hash to identify (or press Enter to return):")
    h = input("> ").strip()
    if not h:
        return
    cands = identify_hash(h)
    if cands:
        print("Possible types:")
        for c in cands:
            print(f"- {c}")
    else:
        print("No match found in the current rule set.")

def encode_flow():
    # Default order: Argon2id (if available), else bcrypt, else PBKDF2; SHA-256 demo for comparison.
    options = []
    if ARGON2_AVAILABLE: options.append((1, "argon2id"))
    if BCRYPT_AVAILABLE: options.append((2, "bcrypt"))
    options.extend([(3, "pbkdf2-sha256"), (4, "sha256-demo")])

    print("\nChoose hashing scheme:")
    for num, name in options:
        print(f"{num}) {name}")
    default_choice = options[0][0]
    choice = input_int("Scheme", [n for n, _ in options], default=default_choice)
    scheme = dict(options)[choice]

    pw = input_nonempty_password("Plaintext (will be hashed): ")

    if scheme == "argon2id":
        out = hash_argon2(pw)
    elif scheme == "bcrypt":
        out = hash_bcrypt(pw)
    elif scheme == "pbkdf2-sha256":
        out = hash_pbkdf2_sha256(pw)
    elif scheme == "sha256-demo":
        out = hash_sha256_demo(pw)
    else:
        print("Unknown scheme.")
        return

    print("\nHashed output:")
    print(out)

def main():
    while True:
        sel = main_menu()
        if sel == 1:
            identify_flow()
        elif sel == 2:
            encode_flow()
        # Loop back to main menu after each action

if __name__ == "__main__":
    main()

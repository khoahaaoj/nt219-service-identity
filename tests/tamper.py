"""Edit the stock database directly, as an attacker who can write the file but has no key.

Runs in the Inventory pod during TS-04.

Usage:
    python - COMMAND < tests/tamper.py

Commands:
    backup           Save a copy of the database. If a copy exists already, restore it first.
    restore          Put the saved copy back.
    show             Print the encrypted records.
    flip-ciphertext  Flip one bit in the ciphertext of S01.
    flip-dek         Change one character of the wrapped DEK of S01.
    swap             Exchange the records of S01 and S02.
    read-s01-as-s02  Decrypt row S01 with the AAD of S02 (control for the swap case).
    wrapped-dek      Print the wrapped DEK of S01.
"""

import os
import shutil
import sqlite3
import sys

sys.path.insert(0, "/app")  # this script comes from stdin, so the app folder is not on the path
import store

BACKUP = f"{store.DB_PATH}.ts04"
command = sys.argv[1]


def sql(statement, *args):
    """Run one statement directly on the database, bypassing store.py."""
    with sqlite3.connect(store.DB_PATH) as connection:
        return connection.execute(statement, args).fetchall()


def flip(blob):
    """Return a copy with the lowest bit of the first byte flipped."""
    return bytes([blob[0] ^ 1]) + blob[1:]


if command == "backup":
    if os.path.exists(BACKUP):  # an earlier run died halfway: the backup is the correct copy
        shutil.copy(BACKUP, store.DB_PATH)
    shutil.copy(store.DB_PATH, BACKUP)
elif command == "restore":
    if os.path.exists(BACKUP):
        os.replace(BACKUP, store.DB_PATH)
elif command == "show":
    for sku, nonce, ciphertext, wrapped in sql("SELECT sku, nonce, ciphertext, wrapped_dek FROM stock ORDER BY sku"):
        print(f"{sku} nonce={nonce.hex()} ({len(nonce)} bytes) ciphertext+tag={ciphertext.hex()} wrapped_dek={wrapped[:24]}...")
elif command == "flip-ciphertext":
    sql("UPDATE stock SET ciphertext = ? WHERE sku = 'S01'", flip(sql("SELECT ciphertext FROM stock WHERE sku = 'S01'")[0][0]))
elif command == "flip-dek":  # character 20 is past the "vault:v1:" prefix
    wrapped = sql("SELECT wrapped_dek FROM stock WHERE sku = 'S01'")[0][0]
    sql("UPDATE stock SET wrapped_dek = ? WHERE sku = 'S01'", wrapped[:20] + ("A" if wrapped[20] != "A" else "B") + wrapped[21:])
elif command == "swap":  # sku is the primary key, so go through temporary names
    sql("UPDATE stock SET sku = CASE sku WHEN 'S01' THEN 'S02' ELSE 'S01' END || '-tmp' WHERE sku IN ('S01', 'S02')")
    sql("UPDATE stock SET sku = substr(sku, 1, 3) WHERE sku LIKE '%-tmp'")
elif command == "read-s01-as-s02":  # control for the swap case: with the AAD set back to S02 it decrypts
    real_aad = store._aad
    store._aad = lambda sku: real_aad("S02")
    print(store.read("S01")[0])
elif command == "wrapped-dek":
    print(sql("SELECT wrapped_dek FROM stock WHERE sku = 'S01'")[0][0])

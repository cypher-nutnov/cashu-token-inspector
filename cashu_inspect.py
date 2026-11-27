#!/usr/bin/env python3
"""cashu-inspect - a small command-line inspector for Cashu ecash tokens.

Cashu is a Chaumian ecash protocol for Bitcoin (https://cashu.space).
Tokens are portable strings (``cashuA...`` for the V3 JSON format and
``cashuB...`` for the V4 CBOR format, per NUT-00) that carry proofs
issued by a mint. This tool works fully offline: it decodes a token,
shows what is inside it (total value, mints, keysets, proof count),
validates its structure, and can build a V3 token from a proofs file.

It never spends, melts, or connects a wallet. Decoding is read-only.

Usage:
    python3 cashu_inspect.py decode  <token>
    python3 cashu_inspect.py summary <token>
    python3 cashu_inspect.py validate <token>
    python3 cashu_inspect.py encode proofs.json
    python3 cashu_inspect.py mint-info [mint-url]
    python3 cashu_inspect.py demo

Only the Python standard library is used (Python 3.9+).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
import urllib.request

DEFAULT_TEST_MINT = "https://testnut.cashu.space"


class TokenError(ValueError):
    """Raised when a token cannot be parsed or is structurally invalid."""


# --------------------------------------------------------------------------
# Minimal CBOR decoder (enough for Cashu V4 tokens, NUT-00).
# Supports major types 0-5, simple values, and byte/text strings.
# --------------------------------------------------------------------------

def _cbor_read(data: bytes, pos: int):
    if pos >= len(data):
        raise TokenError("Unexpected end of CBOR data")
    first = data[pos]
    pos += 1
    major = first >> 5
    info = first & 0x1F

    def read_uint(nbytes: int, p: int):
        return int.from_bytes(data[p:p + nbytes], "big"), p + nbytes

    if info < 24:
        arg = info
    elif info == 24:
        arg, pos = read_uint(1, pos)
    elif info == 25:
        arg, pos = read_uint(2, pos)
    elif info == 26:
        arg, pos = read_uint(4, pos)
    elif info == 27:
        arg, pos = read_uint(8, pos)
    else:
        raise TokenError(f"Unsupported CBOR additional info: {info}")

    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        return data[pos:pos + arg], pos + arg
    if major == 3:
        return data[pos:pos + arg].decode("utf-8"), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _cbor_read(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(arg):
            key, pos = _cbor_read(data, pos)
            value, pos = _cbor_read(data, pos)
            mapping[key] = value
        return mapping, pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        raise TokenError(f"Unsupported CBOR simple value: {info}")
    raise TokenError(f"Unsupported CBOR major type: {major}")


def _b64decode_padded(payload: str) -> bytes:
    payload = payload.strip()
    padding = "=" * (-len(payload) % 4)
    try:
        return base64.urlsafe_b64decode(payload + padding)
    except (binascii.Error, ValueError) as exc:
        raise TokenError(f"Token payload is not valid base64: {exc}") from exc


# --------------------------------------------------------------------------
# Token parsing (NUT-00)
# --------------------------------------------------------------------------

def parse_token(token: str) -> dict:
    """Parse a Cashu token string into a normalised dict.

    Returns {"version": 3|4, "entries": [{"mint": str, "unit": str,
    "proofs": [{"amount": int, "id": str, "secret": str, "C": str}]}]}
    """
    token = token.strip()
    if token.startswith("cashuA"):
        raw = _b64decode_padded(token[len("cashuA"):])
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TokenError(f"V3 token payload is not valid JSON: {exc}") from exc
        entries = []
        for entry in data.get("token", []):
            entries.append({
                "mint": entry.get("mint", ""),
                "unit": data.get("unit", "sat"),
                "proofs": entry.get("proofs", []),
            })
        return {"version": 3, "entries": entries, "memo": data.get("memo", "")}
    if token.startswith("cashuB"):
        raw = _b64decode_padded(token[len("cashuB"):])
        data, _ = _cbor_read(raw, 0)
        if not isinstance(data, dict):
            raise TokenError("V4 token payload is not a CBOR map")
        entries = []
        for entry in data.get("t", []):
            proofs = []
            for proof in entry.get("p", []):
                c_val = proof.get("c", b"")
                proofs.append({
                    "amount": proof.get("a", 0),
                    "id": proof.get("i", b"").hex()
                    if isinstance(proof.get("i"), (bytes, bytearray))
                    else proof.get("i", ""),
                    "secret": proof.get("s", ""),
                    "C": c_val.hex()
                    if isinstance(c_val, (bytes, bytearray)) else c_val,
                })
            entries.append({
                "mint": entry.get("m", ""),
                "unit": data.get("u", "sat"),
                "proofs": proofs,
            })
        return {"version": 4, "entries": entries, "memo": data.get("d", "")}
    raise TokenError("Token must start with 'cashuA' (V3) or 'cashuB' (V4)")


def validate_token(parsed: dict) -> list[str]:
    """Return a list of structural problems; empty means valid."""
    problems = []
    if not parsed["entries"]:
        problems.append("Token contains no mint entries")
    for i, entry in enumerate(parsed["entries"]):
        if not entry["mint"]:
            problems.append(f"Entry {i}: missing mint URL")
        if not entry["proofs"]:
            problems.append(f"Entry {i}: no proofs")
        for j, proof in enumerate(entry["proofs"]):
            amount = proof.get("amount")
            if not isinstance(amount, int) or amount <= 0:
                problems.append(f"Entry {i} proof {j}: amount must be a positive integer")
            elif amount & (amount - 1) != 0:
                problems.append(
                    f"Entry {i} proof {j}: amount {amount} is not a power of two "
                    "(Cashu amounts are powers of two, NUT-00)"
                )
            if not proof.get("secret"):
                problems.append(f"Entry {i} proof {j}: missing secret")
            if not proof.get("C"):
                problems.append(f"Entry {i} proof {j}: missing signature (C)")
    return problems


def summarise(parsed: dict) -> dict:
    total = 0
    per_mint = {}
    proof_count = 0
    for entry in parsed["entries"]:
        subtotal = sum(p.get("amount", 0) for p in entry["proofs"])
        total += subtotal
        proof_count += len(entry["proofs"])
        key = entry["mint"] or "(unknown mint)"
        per_mint[key] = per_mint.get(key, 0) + subtotal
    return {
        "version": parsed["version"],
        "unit": parsed["entries"][0]["unit"] if parsed["entries"] else "sat",
        "total_amount": total,
        "proof_count": proof_count,
        "per_mint": per_mint,
        "memo": parsed.get("memo", ""),
    }


def encode_v3(mint: str, unit: str, proofs: list[dict], memo: str = "") -> str:
    """Build a cashuA (V3) token string from proofs."""
    payload = {"token": [{"mint": mint, "proofs": proofs}], "unit": unit}
    if memo:
        payload["memo"] = memo
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return "cashuA" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def fetch_mint_info(mint_url: str) -> dict:
    """Fetch the public /v1/info document of a mint (NUT-06). Read-only."""
    url = mint_url.rstrip("/") + "/v1/info"
    request = urllib.request.Request(url, headers={"User-Agent": "cashu-inspect/1.0"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _mask(secret: str) -> str:
    if len(secret) <= 10:
        return secret[:2] + "***"
    return secret[:6] + "..." + secret[-4:]


def cmd_decode(token: str) -> int:
    parsed = parse_token(token)
    print(f"Token version: V{parsed['version']}")
    if parsed.get("memo"):
        print(f"Memo: {parsed['memo']}")
    for entry in parsed["entries"]:
        print(f"\nMint: {entry['mint']}  (unit: {entry['unit']})")
        for proof in entry["proofs"]:
            print(
                f"  amount={proof.get('amount')}  keyset={proof.get('id', '')}  "
                f"secret={_mask(str(proof.get('secret', '')))}"
            )
    summary = summarise(parsed)
    print(f"\nTotal: {summary['total_amount']} {summary['unit']} "
          f"across {summary['proof_count']} proof(s)")
    return 0


def cmd_summary(token: str) -> int:
    summary = summarise(parse_token(token))
    print(json.dumps(summary, indent=2))
    return 0


def cmd_validate(token: str) -> int:
    parsed = parse_token(token)
    problems = validate_token(parsed)
    if problems:
        print("INVALID token:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    summary = summarise(parsed)
    print(f"Valid V{parsed['version']} token: {summary['total_amount']} "
          f"{summary['unit']}, {summary['proof_count']} proof(s), "
          f"{len(summary['per_mint'])} mint(s).")
    return 0


def cmd_encode(path: str) -> int:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    token = encode_v3(
        mint=data["mint"],
        unit=data.get("unit", "sat"),
        proofs=data["proofs"],
        memo=data.get("memo", ""),
    )
    problems = validate_token(parse_token(token))
    if problems:
        print("Encoded token failed validation:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(token)
    return 0


def cmd_mint_info(mint_url: str) -> int:
    info = fetch_mint_info(mint_url)
    print(f"Mint: {mint_url}")
    print(f"Name: {info.get('name', '(unnamed)')}")
    print(f"Version: {info.get('version', '(unknown)')}")
    description = info.get("description") or info.get("description_long") or ""
    if description:
        print(f"Description: {description}")
    nuts = info.get("nuts", {})
    supported = sorted(str(k) for k in nuts.keys())
    print(f"Supported NUTs: {', '.join(supported) if supported else '(none listed)'}")
    return 0


DEMO_PROOFS = [
    {"amount": 8, "id": "009a1f293253e41e",
     "secret": "demo-secret-alpha-0000000000000001",
     "C": "02" + "ab" * 32},
    {"amount": 2, "id": "009a1f293253e41e",
     "secret": "demo-secret-beta-00000000000000002",
     "C": "03" + "cd" * 32},
    {"amount": 1, "id": "009a1f293253e41e",
     "secret": "demo-secret-gamma-0000000000000003",
     "C": "02" + "ef" * 32},
]


def cmd_demo() -> int:
    token = encode_v3(DEFAULT_TEST_MINT, "sat", DEMO_PROOFS,
                      memo="cashu-inspect demo token (not real ecash)")
    print("Demo token (structurally valid, worthless - fake proofs):\n")
    print(token)
    print("\n--- decode ---")
    cmd_decode(token)
    print("\n--- validate ---")
    return cmd_validate(token)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cashu-inspect",
        description="Decode, inspect and validate Cashu ecash tokens (offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("decode", "summary", "validate"):
        p = sub.add_parser(name)
        p.add_argument("token", help="cashuA... or cashuB... token string")
    p = sub.add_parser("encode")
    p.add_argument("file", help="JSON file: {mint, unit, proofs, memo?}")
    p = sub.add_parser("mint-info")
    p.add_argument("mint", nargs="?", default=DEFAULT_TEST_MINT,
                   help=f"Mint base URL (default: {DEFAULT_TEST_MINT})")
    sub.add_parser("demo")
    args = parser.parse_args(argv)

    try:
        if args.command == "decode":
            return cmd_decode(args.token)
        if args.command == "summary":
            return cmd_summary(args.token)
        if args.command == "validate":
            return cmd_validate(args.token)
        if args.command == "encode":
            return cmd_encode(args.file)
        if args.command == "mint-info":
            return cmd_mint_info(args.mint)
        if args.command == "demo":
            return cmd_demo()
    except TokenError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # network / file errors surfaced plainly
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

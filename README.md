# cashu-token-inspector

A small, dependency-free command-line tool that **decodes, inspects and
validates Cashu ecash tokens** — built for [Nut November](https://nutnovember.org/),
the November 2026 community hackathon for [Cashu](https://cashu.space),
the open-source Chaumian ecash protocol for Bitcoin.

Cashu tokens are the strings that start with `cashuA...` (V3, JSON) or
`cashuB...` (V4, CBOR) defined in
[NUT-00](https://github.com/cashubtc/nuts/blob/main/00.md). They are easy
to copy-paste and hard to eyeball: you cannot tell what a token is worth,
which mint issued it, or whether it is even well-formed without decoding
it. This tool answers those questions offline, in one command.

## What it does

- **decode** — parse a `cashuA` (V3) or `cashuB` (V4) token and show every
  mint entry and proof inside it (secrets are masked in the output).
- **summary** — machine-readable JSON summary: total amount, proof count,
  per-mint totals, unit and memo.
- **validate** — structural checks per NUT-00: positive power-of-two
  amounts, present secrets and signatures, at least one proof per mint.
- **encode** — build a valid V3 token from a proofs JSON file (useful for
  testing wallets and parsers), re-validating the result before printing.
- **mint-info** — fetch and summarise a mint's public `/v1/info` document
  (NUT-06): name, version and which NUTs it supports. Read-only.
- **demo** — generate a structurally valid demo token with fake proofs
  and run decode + validate on it, so you can see the tool work with no
  real ecash involved.

Safety by design: the tool **never spends, melts, swaps or connects a
wallet**. Decoding is read-only, and everything except `mint-info` works
fully offline. Only the Python standard library is used.

## Requirements

- Python 3.9 or newer. No packages to install.

## Quick start

```bash
# See it work end to end with a fake demo token
python3 cashu_inspect.py demo

# Decode a real token you received
python3 cashu_inspect.py decode 'cashuAeyJ0b2tlbiI6...'

# JSON summary for scripts
python3 cashu_inspect.py summary 'cashuAeyJ0b2tlbiI6...'

# Check a token is well-formed (exit code 1 if not)
python3 cashu_inspect.py validate 'cashuB...'

# Build a token from proofs (see example_proofs.json)
python3 cashu_inspect.py encode example_proofs.json

# Look up a mint (defaults to the public test mint)
python3 cashu_inspect.py mint-info https://testnut.cashu.space
```

## Example output

```
$ python3 cashu_inspect.py demo
...
Valid V3 token: 11 sat, 3 proof(s), 1 mint(s).
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests cover the V3 encode/parse round-trip, total and proof-count
summaries, power-of-two validation, rejection of malformed input, and
the minimal CBOR reader used for V4 tokens.

## How it works

- V3 tokens are base64url-encoded JSON; the parser normalises them into
  a common internal shape shared with V4.
- V4 tokens are base64url-encoded CBOR; a small purpose-built CBOR
  reader (major types 0–5 plus simple values) decodes them without any
  third-party dependency.
- Validation follows NUT-00: Cashu proof amounts are always powers of
  two, and every proof carries an `amount`, a keyset `id`, a `secret`
  and a blind signature `C`.

## Licence

MIT — see [LICENSE](LICENSE).

## Hackathon note

Built entirely in November 2026 for Nut November, with the help of a
coding agent (encouraged by the hackathon rules). Project name for the
submission: **Cashu Token Inspector**.

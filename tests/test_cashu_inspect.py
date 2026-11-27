#!/usr/bin/env python3
"""Tests for cashu_inspect. Run: python3 -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cashu_inspect as ci


class TestV3RoundTrip(unittest.TestCase):
    def setUp(self):
        self.token = ci.encode_v3(
            "https://testnut.cashu.space", "sat", ci.DEMO_PROOFS, memo="test"
        )

    def test_prefix(self):
        self.assertTrue(self.token.startswith("cashuA"))

    def test_parse_total(self):
        parsed = ci.parse_token(self.token)
        summary = ci.summarise(parsed)
        self.assertEqual(summary["total_amount"], 11)
        self.assertEqual(summary["proof_count"], 3)
        self.assertEqual(summary["version"], 3)

    def test_validate_clean(self):
        parsed = ci.parse_token(self.token)
        self.assertEqual(ci.validate_token(parsed), [])


class TestValidation(unittest.TestCase):
    def test_non_power_of_two_flagged(self):
        proofs = [dict(ci.DEMO_PROOFS[0], amount=3)]
        parsed = ci.parse_token(ci.encode_v3("https://mint.example", "sat", proofs))
        problems = ci.validate_token(parsed)
        self.assertTrue(any("power of two" in p for p in problems))

    def test_garbage_rejected(self):
        with self.assertRaises(ci.TokenError):
            ci.parse_token("not-a-token")

    def test_empty_payload_rejected(self):
        with self.assertRaises(ci.TokenError):
            ci.parse_token("cashuA!!!")


class TestCbor(unittest.TestCase):
    def test_roundtrip_map(self):
        # Hand-built CBOR: {"a": 1} -> a1 61 61 01
        data = bytes([0xA1, 0x61, 0x61, 0x01])
        value, pos = ci._cbor_read(data, 0)
        self.assertEqual(value, {"a": 1})
        self.assertEqual(pos, len(data))


if __name__ == "__main__":
    unittest.main()

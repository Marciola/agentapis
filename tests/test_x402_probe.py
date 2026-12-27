# SPDX-License-Identifier: Apache-2.0
import io
import unittest
import urllib.error
from email.message import Message

from agentapis.healthcheck import check_entry


def _make_402(headers_dict):
    def _opener(req, timeout=10):
        msg = Message()
        for k, v in headers_dict.items():
            msg[k] = v
        raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", msg, io.BytesIO(b""))
    return _opener


class TestX402ChallengeProbe(unittest.TestCase):
    def test_402_with_payment_required_header_is_verified(self):
        res = check_entry(
            {"id": "demo-x402", "healthcheck_url": "https://example.com/pay"},
            opener=_make_402({"PAYMENT-REQUIRED": "x402-v2 base usdc"}),
        )
        self.assertEqual(res.status, "payment_required_x402")
        self.assertTrue(res.x402_header_verified)
        self.assertIn("verified", res.detail)

    def test_402_without_challenge_header_is_unverified(self):
        res = check_entry(
            {"id": "plain-402", "healthcheck_url": "https://example.com/pay"},
            opener=_make_402({}),
        )
        self.assertEqual(res.status, "payment_required_x402")
        self.assertFalse(res.x402_header_verified)
        self.assertIn("no x402", res.detail)


if __name__ == "__main__":
    unittest.main()

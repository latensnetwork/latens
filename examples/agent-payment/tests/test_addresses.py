#!/usr/bin/env python3
"""Checks how agent_payment.py reads addresses and invoices. No network, no wallet: python3 test_addresses.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent_payment as ap

# The same vector is in src/wallet.rs (checked_address_vector_and_networks).
PLAIN = ("faa12d6ec721bea2ac519475bb312941e59c68c5ec6e367ff1ccf39046447a18"
         "ed225e095a3bca7534cfd5aece657d9d2c8493eeea8491657fe0b060729eaf14")
CHECKED = "ltnsm" + PLAIN + "00480e15"


class Addresses(unittest.TestCase):
    def test_both_forms_become_the_plain_one(self):
        for s in (PLAIN, PLAIN.upper(), CHECKED, CHECKED.upper(), f" {CHECKED}\n"):
            self.assertEqual(ap.plain_address(s), PLAIN)

    def test_typos_and_other_networks_are_refused(self):
        for i in range(5, len(CHECKED)):
            typo = CHECKED[:i] + ("1" if CHECKED[i] == "0" else "0") + CHECKED[i + 1:]
            self.assertIsNone(ap.plain_address(typo), i)
        for s in (None, "", "ltnsm", CHECKED[:-1], CHECKED + "0", CHECKED[:133], CHECKED[5:], PLAIN[1:],
                  CHECKED.replace("ltnsm", "ltnsq"), "ltnsq2vXkT9"):
            self.assertIsNone(ap.plain_address(s), s)

    def test_invoices(self):
        for a in (PLAIN, CHECKED):
            self.assertEqual(ap.parse_invoice(f"latens:{a}?amount=.3&id=trade-5"), {"to": PLAIN, "amount": "0.3", "id": "trade-5"})
        self.assertIsNone(ap.parse_invoice(f"latens:{CHECKED[:-1]}0?amount=1"))


if __name__ == "__main__":
    unittest.main()

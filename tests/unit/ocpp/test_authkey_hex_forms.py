# -*- coding: utf-8 -*-
"""Hex AuthorizationKey handling for OCPP HTTP Basic auth.

OCPP 1.6 security whitepaper (ed. 4) A00.FR.205/304 store the password "Hexadecimal
represented" (16-20 bytes). libocpp sends the text on the wire; MicroOcpp and Zaptec
(default) send the decoded bytes. OIDA sends the literal form first, then the decoded one.
"""

import base64
import unittest
from unittest.mock import Mock

from oida.protocols.ocpp.scanner import OCPPScanner, basic_auth_candidates
from tests.unit.ocpp.test_security_probes import _make_instance

KEY_HEX = "00112233445566778899aabbccddeeff"  # 16 bytes
KEY_BYTES = bytes.fromhex(KEY_HEX)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


class TestCandidates(unittest.TestCase):
    def test_hex_key_yields_literal_then_decoded(self):
        c = basic_auth_candidates("CP001", KEY_HEX)
        self.assertEqual(
            c,
            [
                ("literal", _b64(b"CP001:" + KEY_HEX.encode())),
                ("hex-decoded", _b64(b"CP001:" + KEY_BYTES)),
            ],
        )

    def test_max_length_hex_key(self):
        self.assertEqual(len(basic_auth_candidates("u", "ab" * 20)), 2)

    def test_non_hex_or_wrong_length_literal_only(self):
        for pw in ("SecureKey123", "ab" * 15, "ab" * 21, KEY_HEX + "a", "zz" * 16, "", None):
            self.assertEqual(len(basic_auth_candidates("u", pw)), 1, pw)

    def test_utf8_username_and_password(self):
        cands = basic_auth_candidates("Ladestation-ä", "päss")
        self.assertEqual(len(cands), 1)
        self.assertEqual(base64.b64decode(cands[0][1]), "Ladestation-ä:päss".encode("utf-8"))


class TestBruteForceForms(unittest.TestCase):
    def test_decoded_form_is_sent_and_reported(self):
        obj = _make_instance()
        sent = []
        accept = _b64(b"CP001:" + KEY_BYTES)

        def probe(url, auth):
            sent.append(auth)
            return Mock() if auth == accept else None

        obj.scanner._connect_with_auth.side_effect = probe
        obj._brute_force_http_auth(["CP001"], ["wrong", KEY_HEX])

        res = obj.results["data"]["brute_force"]["http_auth"]
        self.assertEqual(res["valid"][0]["form"], "hex-decoded")
        self.assertIn(accept, sent)
        # wrong + literal hex + decoded hex: every form actually sent counts
        self.assertEqual(res["tested"], 3)

    def test_literal_hit_does_not_send_decoded_form(self):
        obj = _make_instance()
        obj.args.continue_on_success = True
        lit = _b64(b"CP001:" + KEY_HEX.encode())
        obj.scanner._connect_with_auth.side_effect = lambda url, auth: (
            Mock() if auth == lit else None
        )
        obj._brute_force_http_auth(["CP001"], [KEY_HEX])
        res = obj.results["data"]["brute_force"]["http_auth"]
        self.assertEqual(
            res["valid"], [{"username": "CP001", "password": KEY_HEX, "form": "literal"}]
        )
        self.assertEqual(res["tested"], 1)
        self.assertEqual(obj.scanner._connect_with_auth.call_count, 2)  # pre-check + literal


class TestConnectForms(unittest.TestCase):
    def _scanner(self, password):
        return OCPPScanner(
            {"target-url": "ws://10.0.0.1:9001/CP001", "username": "CP001", "password": password}
        )

    def test_connect_retries_decoded_after_auth_rejection(self):
        s = self._scanner(KEY_HEX)
        accept = _b64(b"CP001:" + KEY_BYTES)
        seen = []

        def once(value):
            seen.append(value)
            if value == accept:
                return "conn"
            s._last_connect_error = ("HTTP", 401)
            return None

        s._connect_once = once
        self.assertEqual(s.connect(), "conn")
        self.assertEqual(seen, [_b64(b"CP001:" + KEY_HEX.encode()), accept])
        self.assertEqual(s._basic_auth_value(), accept)  # probes reuse the working form

    def test_connect_does_not_retry_on_transport_error(self):
        s = self._scanner(KEY_HEX)
        calls = []

        def once(value):
            calls.append(value)
            s._last_connect_error = ("REFUSED",)

        s._connect_once = once
        self.assertIsNone(s.connect())
        self.assertEqual(len(calls), 1)

    def test_plain_password_single_attempt(self):
        s = self._scanner("SecureKey123")
        calls = []

        def once(value):
            calls.append(value)
            s._last_connect_error = ("HTTP", 403)

        s._connect_once = once
        self.assertIsNone(s.connect())
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()

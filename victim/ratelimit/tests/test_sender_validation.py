import ctypes
import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sender_validation as auth
import sender_validation_experiment as experiment


class CookieTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"s" * 32
        self.request = auth.REQUEST + b"n" * 12 + b"p" * 24
        self.issued = 100_000_000_000
        self.challenge = auth.make_challenge(
            self.secret, "10.77.0.2", "10.77.0.1", 1234, self.request, now_ns=self.issued
        )
        self.response = auth.RESPONSE + self.challenge[4:]

    def test_cookie_is_bound_and_has_fixed_expiry_on_replay(self):
        self.assertEqual(len(self.request), len(self.challenge))
        for later in (self.issued + 1, self.issued + auth.COOKIE_LIFETIME_NS - 1):
            self.assertEqual(
                self.issued + auth.COOKIE_LIFETIME_NS,
                auth.response_expiry(
                    self.secret, "10.77.0.2", "10.77.0.1", 1234, self.response, now_ns=later
                ),
            )
        for source, destination, port in (
            ("10.77.0.3", "10.77.0.1", 1234),
            ("10.77.0.2", "10.77.0.3", 1234),
            ("10.77.0.2", "10.77.0.1", 1235),
        ):
            self.assertIsNone(
                auth.response_expiry(
                    self.secret, source, destination, port, self.response, now_ns=self.issued + 1
                )
            )
        self.assertIsNone(
            auth.response_expiry(
                self.secret,
                "10.77.0.2",
                "10.77.0.1",
                1234,
                self.response,
                now_ns=self.issued + auth.COOKIE_LIFETIME_NS,
            )
        )
        self.assertIsNone(
            auth.response_expiry(
                self.secret,
                "10.77.0.2",
                "10.77.0.1",
                1234,
                self.response[:-1] + b"x",
                now_ns=self.issued + 1,
            )
        )

    def test_configured_lifetime_bounds_permit_and_replay(self):
        lifetime_ns = 1_000_000_000
        self.assertEqual(
            self.issued + lifetime_ns,
            auth.response_expiry(
                self.secret,
                "10.77.0.2",
                "10.77.0.1",
                1234,
                self.response,
                now_ns=self.issued + 1,
                lifetime_ns=lifetime_ns,
            ),
        )
        self.assertIsNone(
            auth.response_expiry(
                self.secret,
                "10.77.0.2",
                "10.77.0.1",
                1234,
                self.response,
                now_ns=self.issued + lifetime_ns,
                lifetime_ns=lifetime_ns,
            )
        )
        admission = Mock()
        with patch.object(auth.time, "monotonic_ns", return_value=self.issued + 1):
            auth.handle_packet(
                self.response,
                ("10.77.0.2", 50000),
                "10.77.0.1",
                1234,
                self.secret,
                admission,
                lifetime_ns=lifetime_ns,
            )
        admission.authorize.assert_called_once_with("10.77.0.2", self.issued + lifetime_ns)

    def test_only_a_valid_proof_grants_a_permit(self):
        admission = Mock()
        self.assertIsNone(
            auth.handle_packet(
                b"RSST" + b"x" * 12, ("10.77.0.2", 50000), "10.77.0.1", 1234, self.secret, admission
            )
        )

        self.assertIsNone(
            auth.handle_packet(
                self.response[:-1] + b"x",
                ("10.77.0.2", 50000),
                "10.77.0.1",
                1234,
                self.secret,
                admission,
            )
        )

        with patch.object(auth.time, "monotonic_ns", return_value=self.issued + 1):
            self.assertEqual(
                auth.ACK + b"n" * 12,
                auth.handle_packet(
                    self.response, ("10.77.0.2", 50000), "10.77.0.1", 1234, self.secret, admission
                ),
            )
        admission.authorize.assert_called_once_with(
            "10.77.0.2", self.issued + auth.COOKIE_LIFETIME_NS
        )

        admission.authorize.side_effect = OSError("map unavailable")
        with patch.object(auth.time, "monotonic_ns", return_value=self.issued + 1):
            with self.assertLogs(level="ERROR"):
                self.assertIsNone(
                    auth.handle_packet(
                        self.response,
                        ("10.77.0.2", 50000),
                        "10.77.0.1",
                        1234,
                        self.secret,
                        admission,
                    )
                )

    @patch.object(auth.ctypes.util, "find_library", return_value="libbpf.so.1")
    @patch.object(auth.ctypes, "CDLL")
    @patch.object(auth.os, "close")
    def test_map_update_uses_ipv4_bytes_and_absolute_monotonic_expiry(self, close, library, _find):
        lib = library.return_value
        lib.bpf_obj_get.return_value = 19
        lib.bpf_map_update_elem.return_value = 0
        with auth.AdmissionMap("/sys/fs/bpf/test") as admission:
            admission.authorize("10.77.0.2", 123456789)
        key_ptr = lib.bpf_map_update_elem.call_args.args[1]
        value_ptr = lib.bpf_map_update_elem.call_args.args[2]
        self.assertEqual(b"\x0a\x4d\x00\x02", ctypes.string_at(key_ptr, 4))
        self.assertEqual(
            123456789, ctypes.cast(value_ptr, ctypes.POINTER(ctypes.c_uint64)).contents.value
        )
        close.assert_called_once_with(19)

    def test_client_completes_udp_handshake(self):
        secret = b"t" * 32
        admission = Mock()

        class FakeSocket:
            replies = []

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def bind(self, _address):
                pass

            def settimeout(self, _seconds):
                pass

            def sendto(self, payload, peer):
                reply = auth.handle_packet(
                    payload, ("10.77.0.2", 50000), peer[0], peer[1], secret, admission
                )
                self.replies.append((reply, peer))

            def recvfrom(self, _length):
                return self.replies.pop(0)

        with patch.object(auth.socket, "socket", return_value=FakeSocket()):
            auth.validate_client("10.77.0.2", "10.77.0.1", 1234)
        self.assertEqual(1, admission.authorize.call_count)


class ExperimentTests(unittest.TestCase):
    def test_replay_mode_requires_two_distinct_reply_capable_sources(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            experiment.parse_arguments(
                [
                    "--mode",
                    "replay",
                    "--source",
                    "10.77.0.2",
                    "--destination",
                    "10.77.0.1",
                    "--port",
                    "1234",
                    "--trial-id",
                    "1",
                ]
            )

    def test_admission_rejects_duplicate_sources(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            experiment.parse_arguments(
                [
                    "--mode",
                    "admission",
                    "--source",
                    "10.77.0.2",
                    "--source",
                    "10.77.0.2",
                    "--destination",
                    "10.77.0.1",
                    "--port",
                    "1234",
                    "--trial-id",
                    "1",
                ]
            )


if __name__ == "__main__":
    unittest.main()

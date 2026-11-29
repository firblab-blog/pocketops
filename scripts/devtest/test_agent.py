#!/usr/bin/env python3
# =============================================================================
# test_agent.py: tests for the device-test helpers that need no device.
# =============================================================================
# Key mapping, the RGB565 -> PNG writer, the journal parser (with lines as
# the CardputerZero's user manager prints them) and the HTML report.
#
# Usage:   python3 -I -m unittest discover -s scripts/devtest -p 'test_*.py'
#          (run by scripts/ci-local.sh and CI)
# =============================================================================
import os
import struct
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent  # noqa: E402
import report  # noqa: E402


class Keys(unittest.TestCase):
    def test_letters_digits_and_shift(self):
        self.assertEqual(agent.char_code("q"), (16, False))
        self.assertEqual(agent.char_code("L"), (38, True))
        self.assertEqual(agent.char_code("m"), (50, False))
        self.assertEqual(agent.char_code("1"), (2, False))
        self.assertEqual(agent.char_code("0"), (11, False))
        self.assertEqual(agent.char_code(" "), (57, False))

    def test_unknown_characters_are_refused(self):
        for ch in "-@!é":
            with self.assertRaises(ValueError):
                agent.char_code(ch)

    def test_the_test_passphrase_can_be_typed(self):
        for ch in agent.TEST_PASS:
            agent.char_code(ch)

    def test_input_event_is_24_bytes(self):
        e = agent.event(30, 1)
        self.assertEqual(len(e), 24)
        self.assertEqual(struct.unpack("qqHHi", e)[2:], (1, 30, 1))


class Png(unittest.TestCase):
    def test_rgb565_frame_becomes_a_valid_png(self):
        # Pure red, green and blue pixels, then white.
        px = [0xF800, 0x07E0, 0x001F, 0xFFFF]
        raw = b"".join(struct.pack("<H", v) for v in px)
        png = agent.rgb565_png(raw, width=4, height=1)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        # IHDR then IDAT; check sizes and pixels.
        w, h = struct.unpack(">II", png[16:24])
        self.assertEqual((w, h), (4, 1))
        idat_len = struct.unpack(">I", png[33:37])[0]
        self.assertEqual(png[37:41], b"IDAT")
        rows = zlib.decompress(png[41:41 + idat_len])
        self.assertEqual(rows[0], 0)
        self.assertEqual(rows[1:], bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]))


class Journal(unittest.TestCase):
    LINES = [
        "Started pocketops.service - [systemd-run] /usr/bin/pocketops.",
        "pocketops.service: Main process exited, code=exited, status=13/n/a",
        "pocketops.service: Failed with result 'exit-code'.",
        "Started pocketops-setup.service - [systemd-run] /usr/bin/pocketops --setup --forgot.",
        "pocketops-setup.service: Deactivated successfully.",
        "Started run-p1234-i1235.service - [systemd-run] /usr/bin/touch /x.",
        "pocketops: no config at /home/u/.config/pocketops/config.yaml; opening setup",
    ]

    def test_starts_and_exit_codes_of_both_units(self):
        self.assertEqual(agent.parse_unit_events(self.LINES), [
            ("pocketops", "started", ""),
            ("pocketops", "exited", 13),
            ("pocketops-setup", "started", "--setup --forgot"),
            ("pocketops-setup", "exited", 0),
        ])


class Report(unittest.TestCase):
    def test_render_escapes_and_counts(self):
        page = report.render({
            "results": [
                {"name": "a", "item": "1", "passed": True, "error": None,
                 "checks": [{"what": "x <y>", "ok": True, "detail": ""}]},
                {"name": "b", "item": "2", "passed": False, "error": "boom & bust",
                 "checks": []},
            ],
            "shots": [{"scenario": "a", "label": "home", "file": "01-a-home.png"}],
        })
        self.assertIn("1/2 passed", page)
        self.assertIn("x &lt;y&gt;", page)
        self.assertIn("boom &amp; bust", page)
        self.assertIn("01-a-home.png", page)


if __name__ == "__main__":
    unittest.main()

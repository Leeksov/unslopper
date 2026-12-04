#!/usr/bin/env python3
"""Offline checks for tools/apply_swift_char_strings.py (no IDA, synthetic fixtures).

Optional real-sample check: set UNSLOPPER_SWIFT_CHARS_SAMPLES to a directory
containing the decrypted T-Bank binaries (CodeLock, InContext, Notifications).
The binaries are deliberately not part of this repository.
"""
import importlib.util
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools" / "apply_swift_char_strings.py"
spec = importlib.util.spec_from_file_location("apply_swift_char_strings", MODULE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def small(text):
    raw = text.encode("utf-8")
    assert 1 <= len(raw) <= 15
    disc = 0xE0 if text.isascii() else 0xA0
    return raw + b"\0" * (15 - len(raw)) + bytes([disc | len(raw)])


def large(count, ptr=0x1234):
    return struct.pack("<QQ", 0xD000000000000000 | count, 0x8000000000000000 | ptr)


def char_array(elements, flag=0, header=b"\0" * 16):
    if isinstance(elements, str):
        elements = [small(c) for c in elements]
    n = len(elements)
    return header + struct.pack("<QQ", n, 2 * n + flag) + b"".join(elements)


def build_macho(sections, cputype=m.CPU_TYPE_ARM64):
    """sections: list of (segname, sectname, vmaddr, payload, flags)."""
    ncmds = len(sections)
    cmds_size = ncmds * (72 + 80)
    data_off = (32 + cmds_size + 0xFFF) & ~0xFFF
    cmds, blobs, off = b"", b"", data_off
    for seg, sect, addr, payload, flags in sections:
        zerofill = (flags & 0xFF) == 1
        foff = 0 if zerofill else off
        cmds += struct.pack("<II16sQQQQiiII", m.LC_SEGMENT_64, 72 + 80, seg.encode(), addr,
                            len(payload), foff, 0 if zerofill else len(payload), 3, 3, 1, 0)
        cmds += struct.pack("<16s16sQQIIIIIIII", sect.encode(), seg.encode(), addr, len(payload),
                            foff, 3, 0, 0, flags, 0, 0, 0)
        if not zerofill:
            blobs += payload
            off += len(payload)
    hdr = struct.pack("<IiiIIIII", m.MH_MAGIC_64, cputype, 0, 2, ncmds, cmds_size, 0, 0)
    out = hdr + cmds
    return out + b"\0" * (data_off - len(out)) + blobs


def build_fat(slices):
    """slices: list of (cputype, macho_bytes)."""
    hdr = struct.pack(">II", m.FAT_MAGIC, len(slices))
    off = 0x4000
    entries, body = b"", b""
    for cpu, data in slices:
        entries += struct.pack(">iiIII", cpu, 0, off + len(body), len(data), 14)
        body += data + b"\0" * ((-len(data)) % 0x4000)
    head = hdr + entries
    return head + b"\0" * (off - len(head)) + body


class ElementDecoding(unittest.TestCase):
    def test_ascii_and_utf8_small_strings(self):
        self.assertEqual(m.decode_element(small("a")), ("small", "a"))
        self.assertEqual(small("a")[15], 0xE1)
        self.assertEqual(m.decode_element(small("é")), ("small", "é"))
        self.assertEqual(small("é")[15], 0xA2)
        self.assertEqual(m.decode_element(small("\U0001F44D\U0001F3FD")),
                         ("small", "\U0001F44D\U0001F3FD"))

    def test_malformed_elements(self):
        e = bytearray(small("ab"))
        e[5] = 1                                   # junk in the padding
        self.assertEqual(m.decode_element(bytes(e))[0], "bad")
        self.assertEqual(m.decode_element(b"\0" * 16)[0], "bad")
        e = bytearray(small("a"))
        e[0] = 0xC3                                # non-ASCII byte under 0xE discriminator
        self.assertEqual(m.decode_element(bytes(e))[0], "bad")
        bad_utf8 = b"\xc3" + b"\0" * 14 + b"\xa1"
        self.assertEqual(m.decode_element(bad_utf8)[0], "bad")
        self.assertEqual(m.decode_element(b"a" + b"\0" * 14 + b"\xa1")[0], "bad")

    def test_large_detection(self):
        self.assertEqual(m.decode_element(large(20))[0], "large")
        self.assertEqual(m.decode_element(large(5))[0], "bad")            # would fit small
        # a chained-fixup pointer in word 0 has stray flag bits -> not a String
        self.assertEqual(m.decode_element(struct.pack("<QQ", 0x8010000000000328,
                                                      0x8010000000000328))[0], "bad")

    def test_grapheme_rule(self):
        for g in ("a", "\r\n", "é", "é", "\U0001F1F7\U0001F1FA",
                  "\U0001F469‍\U0001F4BB", "1️⃣", "中"):
            self.assertTrue(m.is_single_grapheme(g), repr(g))
        for g in ("ab", "Sun", "éa", "中文", "", "\U0001F1F7\U0001F1FA\U0001F1F8"):
            self.assertFalse(m.is_single_grapheme(g), repr(g))


class ArrayDecoding(unittest.TestCase):
    def test_capacity_flag_variants(self):
        for flag in (0, 1):
            rec = m.decode_array(char_array("https://x.test/", flag), 0)
            self.assertEqual(rec["string"], "https://x.test/")
            self.assertEqual(rec["count"], 15)

    def test_header_and_capacity_filters(self):
        self.assertIsNone(m.decode_array(char_array("abc", header=b"\1" + b"\0" * 15), 0))
        bad_cap = b"\0" * 16 + struct.pack("<QQ", 3, 9) + b"".join(small(c) for c in "abc")
        self.assertIsNone(m.decode_array(bad_cap, 0))
        self.assertIsNone(m.decode_array(char_array(""), 0))
        self.assertIsNone(m.decode_array(char_array("abcd")[:-1], 0))      # truncated
        self.assertIsNone(m.decode_array(char_array("ab" * 10), 0, max_count=8))

    def test_non_ascii_join(self):
        rec = m.decode_array(char_array("Привет, мир \U0001F44B\U0001F3FB"), 0)
        self.assertEqual(rec["string"], "Привет, мир \U0001F44B\U0001F3FB")

    def test_string_array_is_rejected_not_joined(self):
        rec = m.decode_array(char_array([small(s) for s in ("Sun", "Mon", "Tue")]), 0)
        self.assertEqual(rec["rejected"], "string_array")
        self.assertEqual(rec["elements"], ["Sun", "Mon", "Tue"])
        self.assertNotIn("string", rec)

    def test_large_elements(self):
        rec = m.decode_array(char_array([small("a"), large(18), small("b")]), 0)
        self.assertEqual(rec["rejected"], "large")
        self.assertEqual(rec["large_elements"], [1])
        self.assertEqual(rec["partial"], "a�b")
        # all-"large" arrays are pointer/enum payloads (seen in real __data), not strings
        self.assertIsNone(m.decode_array(char_array([large(18), large(19)]), 0))
        self.assertIsNone(m.decode_array(
            char_array([struct.pack("<QQ", 0x302, 0x80100000000003FB)]), 0))


class BufferScan(unittest.TestCase):
    def test_scan_with_noise_alignment_and_skip(self):
        base = 0x100080000
        buf = (b"\xAA" * 8 + char_array("push/status") + b"\0" * 8
               + struct.pack("<Q", 0x8010000000000328) * 4
               + char_array([small(s) for s in ("ab", "cd")]) + char_array("Z"))
        buf += b"\0" * 32
        hits, rejected = m.scan_buffer(buf, base, file_offset=0x1000, section="S")
        self.assertEqual([h["string"] for h in hits], ["push/status", "Z"])
        self.assertEqual(hits[0]["va"], base + 8)
        self.assertEqual(hits[0]["file_offset"], 0x1008)
        self.assertEqual([r["rejected"] for r in rejected], ["string_array"])

    def test_unaligned_base(self):
        buf = b"\xAA" * 4 + char_array("hi") + b"\0" * 32
        hits, _ = m.scan_buffer(buf, 0x1004)
        self.assertEqual([(h["va"], h["string"]) for h in hits], [(0x1008, "hi")])


class MachOScan(unittest.TestCase):
    def image(self):
        data = b"\x11" * 24 + char_array("TCSSME.AppDelegate") + b"\0" * 40
        const = char_array("Content-Type") + b"\0" * 40
        return build_macho([
            ("__TEXT", "__const", 0x100001000, char_array("text-only") + b"\0" * 40, 0),
            ("__DATA_CONST", "__const", 0x100004000, const, 0),
            ("__DATA", "__data", 0x100008000, data, 0),
            ("__DATA", "__bss", 0x10000C000, b"\0" * 64, 1),
        ])

    def test_thin(self):
        hits, rejected = m.scan_macho(self.image())
        self.assertEqual([(h["section"], h["string"]) for h in hits],
                         [("__DATA_CONST,__const", "Content-Type"),
                          ("__DATA,__data", "TCSSME.AppDelegate")])
        self.assertEqual(hits[1]["va"], 0x100008018)
        self.assertEqual(rejected, [])

    def test_fat_file_offsets(self):
        thin = self.image()
        fat = build_fat([(0x01000007, build_macho([("__DATA", "__data", 0x2000,
                                                     char_array("wrong") + b"\0" * 40, 0)])),
                         (m.CPU_TYPE_ARM64, thin)])
        hits, _ = m.scan_macho(fat, "arm64")
        self.assertEqual([h["string"] for h in hits], ["Content-Type", "TCSSME.AppDelegate"])
        for h in hits:
            n = h["count"]
            self.assertEqual(struct.unpack_from("<Q", fat, h["file_offset"] + 16)[0], n)
        self.assertEqual([h["string"] for h in m.scan_macho(fat, "x86_64")[0]], ["wrong"])
        with self.assertRaises(ValueError):
            m.scan_macho(build_fat([(0x01000007, thin)]), "arm64")

    def test_cli_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bin"
            p.write_bytes(self.image())
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.cli_main([str(p)]), 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["count"], 2)
            foff = self.image().index(char_array("TCSSME.AppDelegate"))
            self.assertEqual(rep["strings"][1], {
                "va": "0x100008018", "file_offset": "0x%X" % foff, "section": "__DATA,__data",
                "count": 18, "string": "TCSSME.AppDelegate"})


class Naming(unittest.TestCase):
    def test_sanitize(self):
        self.assertEqual(m.sanitize("https://ether-node.site/geo/x"), "ether_node_site_geo_x")
        self.assertEqual(m.sanitize("TCSSME.AppDelegate"), "TCSSME_AppDelegate")
        self.assertEqual(m.sanitize("----"), "u002d002d002d002d")
        self.assertEqual(m.sanitize("Привет"), "u041f04400438043204350442")
        self.assertLessEqual(len(m.sanitize("a" * 200)), 48)

    def test_unique_name(self):
        taken = set()
        self.assertEqual(m.unique_name("swchars_a", taken), "swchars_a")
        self.assertEqual(m.unique_name("swchars_a", taken), "swchars_a_2")

    def test_comment_escapes(self):
        rec = {"string": "a\"b\né", "count": 5}
        self.assertEqual(m.comment_text(rec), 'swchars: "a"b\\n\\xe9" ([Character] x5)')

    def test_getter_plan_never_overwrites_user_names(self):
        refs = {0x10: {0xA}, 0x20: {0xA, 0xB}, 0x30: {0xB}, 0x40: {0xB}, 0x50: {0xA}}
        info = {0x10: ("sub_10", 0x790), 0x20: ("sub_20", 0x100),
                0x30: ("RequestService_send", 0x100), 0x40: ("sub_40", 0x5000),
                0x50: ("str_url_ether_node_site", 0x100)}
        self.assertEqual(m.plan_getter_renames(refs, info), {0x10: 0xA})


@unittest.skipUnless(os.environ.get("UNSLOPPER_SWIFT_CHARS_SAMPLES"),
                     "set UNSLOPPER_SWIFT_CHARS_SAMPLES to the T-Bank sample directory")
class RealSamples(unittest.TestCase):
    EXPECTED = {  # name: (decoded [Character] strings, [String] arrays, anchor va, anchor)
        "CodeLock": (55, 0, 0x100A225A0, "TCSSME.AppDelegate"),
        "InContext": (2, 1, 0x1000E0908, "InvestingLib.AppDelegate"),
        "Notifications": (2, 0, 0x100080400, "push/status"),
    }

    def test_counts_and_anchors(self):
        root = Path(os.environ["UNSLOPPER_SWIFT_CHARS_SAMPLES"])
        for name, (count, string_arrays, va, anchor) in self.EXPECTED.items():
            path = root / name
            if not path.exists():
                continue
            with self.subTest(sample=name):
                hits, rejected = m.scan_macho(path.read_bytes())
                self.assertEqual(len(hits), count)
                self.assertEqual(sum(r["rejected"] == "string_array" for r in rejected),
                                 string_arrays)
                self.assertEqual({h["va"]: h["string"] for h in hits}[va], anchor)


if __name__ == "__main__":
    unittest.main()

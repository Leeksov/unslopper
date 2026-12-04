#!/usr/bin/env python3
"""Recover strings hidden as static Swift ``[Character]`` arrays.

WHAT THESE ARE
--------------
Some disguised iOS apps (observed in T-Bank builds: CodeLock, InContext, the
Notifications appex) never keep sensitive strings (URLs, auth headers, class
names) as C literals.  Each one is a static Swift array of ``Character`` that
is joined at runtime::

    swift_initStaticObject(<[Character] metadata>, &obj)
    String.init<A>(_:)(obj)                    ; join the characters

The static array object lives in ``__DATA,__data`` (sometimes ``__const``)::

    +0x00  16 bytes zero           isa / refcount, filled by swift_initStaticObject
    +0x10  u64 count n
    +0x18  u64 capacityAndFlags    (cap << 1) | flag  ->  2n or 2n+1
    +0x20  n x 16-byte elements, each a Swift *small* String holding one Character:
           bytes[0..L) UTF-8, bytes[L..15) zero, byte[15] = discriminator | L
           discriminator 0xE0 = immortal|small|ASCII, 0xA0 = immortal|small (non-ASCII)

Elements whose byte 15 is not a small-string discriminator may be *large*
strings (48-bit count + object pointer).  A grapheme of more than 15 UTF-8
bytes is the only way a Character becomes large; arrays with a minority of such
elements are reported (``rejected: large``, with a partial string) and skipped,
because decoding the pointer needs chained-fixup resolution.

False-positive filtering: 1 <= n <= MAX_COUNT, capacity field in {2n, 2n+1},
every element a valid small string (or a plausible large one, see above), and
every element exactly one grapheme (ASCII elements must be a single byte or
CR LF).  The last rule separates ``[Character]`` from ordinary ``[String]``
literal arrays, which share the layout; those are reported as
``rejected: string_array`` with their element list but never joined or applied.

MODES
-----
1. Offline (no IDA) -- parse a thin arm64 Mach-O or a fat binary and print JSON::

       python3 tools/apply_swift_char_strings.py BINARY [--arch arm64] [--out X.json]
       python3 tools/apply_swift_char_strings.py BINARY --text      # one line per string

2. IDAPython applier (dry run by default; nothing is written unless ``--apply``)::

       TVHEADLESS=1 idat -A -L<log> -S"tools/apply_swift_char_strings.py [--apply] \\
           [--no-rename] [--out=report.json]" copy.i64
       # or inside IDA:
       idc.ARGV = ["x", "--apply"]; exec(open("tools/apply_swift_char_strings.py").read())

   With ``--apply`` it names each array ``swchars_<sanitized>`` (only when the
   address has no user name), types the header qwords and element owords,
   adds a repeatable comment with the decoded string, appends a comment at
   every referencing instruction, and renames *dedicated getter* functions
   ``str_<sanitized>`` -- only when the function still has an auto ``sub_``
   name, references exactly one decoded array, and is at most GETTER_MAX bytes.
   User names and existing comments are never overwritten.
"""
import json
import re
import struct
import sys
import unicodedata

MAX_COUNT = 4096
GETTER_MAX = 0x1000
HEADER = 0x20
ELEM = 16
DATA_SECTIONS = ("__data", "__const")
COMMENT_TAG = "swchars:"

CPU_TYPE_ARM64 = 0x0100000C
CPU_NAMES = {"arm64": CPU_TYPE_ARM64, "x86_64": 0x01000007}
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
S_ZEROFILL_TYPES = (0x1, 0xC, 0x12)  # S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL


# --------------------------------------------------------------------------
# element / array decoding (pure)
# --------------------------------------------------------------------------
def decode_element(elem):
    """Decode one 16-byte Swift String.

    Returns ``(kind, text)`` where kind is ``"small"`` (text is the decoded
    string), ``"large"`` (not a small string; text None) or ``"bad"``.
    """
    if len(elem) != ELEM:
        return "bad", None
    disc = elem[15]
    hi = disc & 0xF0
    if hi not in (0xE0, 0xA0):
        return ("large", None) if _looks_large(elem) else ("bad", None)
    n = disc & 0x0F
    if n == 0 or any(elem[n:15]):
        return "bad", None
    raw = bytes(elem[:n])
    if hi == 0xE0:
        if any(b >= 0x80 for b in raw):
            return "bad", None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "bad", None
    if hi == 0xA0 and text.isascii():
        return "bad", None
    return "small", text


def _looks_large(elem):
    """Plausible immortal large String: 48-bit count >= 16, no stray flag bits,
    discriminator nibble 0x8 in the object word (pointer or chained fixup)."""
    w0 = struct.unpack_from("<Q", elem, 0)[0]
    count = w0 & 0xFFFFFFFFFFFF
    return (elem[15] & 0xF0) == 0x80 and 16 <= count < (1 << 20) and not (w0 >> 48) & 0xFFF


_ZWJ = "\u200d"


def _is_extend(ch):
    cp = ord(ch)
    return (unicodedata.category(ch) in ("Mn", "Me", "Mc")
            or ch == _ZWJ
            or 0xFE00 <= cp <= 0xFE0F            # variation selectors
            or 0xE0100 <= cp <= 0xE01EF
            or 0x1F3FB <= cp <= 0x1F3FF          # emoji skin-tone modifiers
            or 0xE0020 <= cp <= 0xE007F)         # emoji tag characters


def is_single_grapheme(text):
    """Conservative approximation of 'this string is one extended grapheme'."""
    if not text:
        return False
    if text == "\r\n":
        return True
    if text.isascii():
        return len(text) == 1
    if len(text) == 1:
        return True
    prev = text[0]
    ri = 1 if 0x1F1E6 <= ord(prev) <= 0x1F1FF else 0
    for ch in text[1:]:
        cp = ord(ch)
        if _is_extend(ch):
            pass
        elif prev == _ZWJ and unicodedata.category(ch) in ("So", "Sk"):
            pass                                   # emoji ZWJ sequence
        elif 0x1F1E6 <= cp <= 0x1F1FF and ri == 1:
            ri = 2                                 # regional-indicator pair (flag)
        elif 0x1100 <= cp <= 0x11FF or 0xD7B0 <= cp <= 0xD7FF:
            pass                                   # conjoining Hangul jamo
        else:
            return False
        prev = ch
    return True


def decode_array(buf, off, max_count=MAX_COUNT):
    """Try to decode a static [Character] object at ``buf[off:]``.

    Returns ``None`` when the header does not match at all, otherwise a dict
    with ``count`` and either ``string`` or ``rejected`` (+ details).
    """
    if off + HEADER > len(buf) or any(buf[off:off + 16]):
        return None
    n, cap = struct.unpack_from("<QQ", buf, off + 16)
    if not (1 <= n <= max_count) or cap not in (2 * n, 2 * n + 1):
        return None
    end = off + HEADER + n * ELEM
    if end > len(buf):
        return None
    chars = []
    large = []
    not_chars = False
    for i in range(n):
        p = off + HEADER + i * ELEM
        kind, text = decode_element(buf[p:p + ELEM])
        if kind == "bad":
            return None
        if kind == "large":
            large.append(i)
            chars.append(None)
            continue
        if not is_single_grapheme(text):
            not_chars = True     # an ordinary [String] literal array
        chars.append(text)
    rec = {"count": n, "capacity_field": cap, "size": HEADER + n * ELEM}
    if large and (len(large) * 2 > n or not_chars):
        return None              # pointer/enum payloads, not a Character array
    if not_chars:
        rec["rejected"] = "string_array"
        rec["elements"] = chars
    elif large:
        rec["rejected"] = "large"
        rec["large_elements"] = large
        rec["partial"] = "".join(c if c is not None else "\ufffd" for c in chars)
    else:
        rec["string"] = "".join(chars)
    return rec


def scan_buffer(buf, base_va, file_offset=None, section=None, align=8,
                max_count=MAX_COUNT):
    """Scan ``buf`` (mapped at ``base_va``) for static [Character] objects.

    Returns ``(hits, rejected)``.  Decoded objects are skipped over, so an
    element can never be reported as the start of another array.
    """
    hits, rejected = [], []
    off = (-base_va) % align
    limit = len(buf) - HEADER - ELEM
    while off <= limit:
        rec = decode_array(buf, off, max_count)
        if rec is None:
            off += align
            continue
        rec["va"] = base_va + off
        if file_offset is not None:
            rec["file_offset"] = file_offset + off
        if section:
            rec["section"] = section
        (rejected if "rejected" in rec else hits).append(rec)
        off += (rec["size"] + align - 1) // align * align
    return hits, rejected


# --------------------------------------------------------------------------
# minimal Mach-O parsing (pure)
# --------------------------------------------------------------------------
def _cstr(b):
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def macho_slice(data, arch="arm64"):
    """Return ``(offset, size)`` of the requested thin slice."""
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        want = CPU_NAMES.get(arch, CPU_TYPE_ARM64)
        pos = 8
        for _ in range(nfat):
            if magic_be == FAT_MAGIC:
                cpu, _sub, off, size, _al = struct.unpack_from(">iiIII", data, pos)
                pos += 20
            else:
                cpu, _sub, off, size, _al, _r = struct.unpack_from(">iiQQII", data, pos)
                pos += 32
            if cpu & 0xFFFFFFFF == want:
                return off, size
        raise ValueError("no %s slice in fat binary" % arch)
    if struct.unpack_from("<I", data, 0)[0] == MH_MAGIC_64:
        return 0, len(data)
    raise ValueError("not a 64-bit Mach-O / fat binary")


def macho_sections(data, slice_off=0):
    """Yield dicts for every section of a 64-bit Mach-O at ``slice_off``."""
    magic, cpu, _sub, _ft, ncmds, _sz, _fl, _r = struct.unpack_from("<IiiIIIII", data, slice_off)
    if magic != MH_MAGIC_64:
        raise ValueError("not MH_MAGIC_64")
    pos = slice_off + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_SEGMENT_64:
            segname = _cstr(data[pos + 8:pos + 24])
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            sp = pos + 72
            for _ in range(nsects):
                sect = _cstr(data[sp:sp + 16])
                seg = _cstr(data[sp + 16:sp + 32])
                addr, size, offset = struct.unpack_from("<QQI", data, sp + 32)
                flags = struct.unpack_from("<I", data, sp + 64)[0]
                yield {"segment": seg or segname, "section": sect, "addr": addr,
                       "size": size, "offset": offset, "flags": flags}
                sp += 80
        pos += cmdsize


def is_candidate_section(seg, sect):
    return seg.startswith("__DATA") and sect in DATA_SECTIONS


def scan_macho(data, arch="arm64", max_count=MAX_COUNT):
    off, _size = macho_slice(data, arch)
    hits, rejected = [], []
    for s in macho_sections(data, off):
        if not is_candidate_section(s["segment"], s["section"]):
            continue
        if (s["flags"] & 0xFF) in S_ZEROFILL_TYPES or s["offset"] == 0:
            continue
        foff = off + s["offset"]
        buf = data[foff:foff + s["size"]]
        h, r = scan_buffer(buf, s["addr"], foff, "%s,%s" % (s["segment"], s["section"]),
                           max_count=max_count)
        hits += h
        rejected += r
    return hits, rejected


# --------------------------------------------------------------------------
# naming helpers (pure)
# --------------------------------------------------------------------------
def sanitize(text, maxlen=48):
    """Turn a decoded string into an identifier fragment."""
    t = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", text)
    t = re.sub(r"[^0-9A-Za-z]+", "_", t).strip("_")
    if not t:
        t = "u" + "".join("%04x" % ord(c) for c in text[:6])
    return t[:maxlen].rstrip("_") or "x"


def comment_text(rec):
    return '%s "%s" ([Character] x%d)' % (
        COMMENT_TAG, rec["string"].encode("unicode_escape").decode("ascii"), rec["count"])


AUTO_FUNC_RE = re.compile(r"^(sub|nullsub|j_sub)_[0-9A-Fa-f]+$")


def is_auto_func_name(name):
    return bool(name) and bool(AUTO_FUNC_RE.match(name))


def unique_name(base, taken):
    name, i = base, 1
    while name in taken:
        i += 1
        name = "%s_%d" % (base, i)
    taken.add(name)
    return name


def plan_getter_renames(func_refs, func_info, getter_max=GETTER_MAX):
    """Pick dedicated getters.

    ``func_refs``: {func_ea: set(array_va)}; ``func_info``: {func_ea: (name, size)}.
    Returns {func_ea: array_va} for functions whose auto name may be replaced.
    """
    out = {}
    for fea, arrays in func_refs.items():
        name, size = func_info[fea]
        if len(arrays) == 1 and size <= getter_max and is_auto_func_name(name):
            out[fea] = next(iter(arrays))
    return out


# --------------------------------------------------------------------------
# IDAPython applier
# --------------------------------------------------------------------------
def ida_main(argv):
    import idc
    import idautils
    import ida_bytes
    import ida_funcs
    import ida_name
    import ida_segment
    try:
        import ida_auto
        ida_auto.auto_wait()
    except Exception:
        pass

    apply = "--apply" in argv
    rename = "--no-rename" not in argv
    out_path = None
    for a in argv:
        if a.startswith("--out="):
            out_path = a[len("--out="):]
    mode = "APPLY" if apply else "DRY-RUN"
    tag = "[swift_chars]"

    hits, rejected = [], []
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        name = ida_segment.get_segm_name(seg) or ""
        sect = name.split(":")[-1].split(",")[-1]
        if sect not in DATA_SECTIONS or (seg.perm & ida_segment.SEGPERM_EXEC):
            continue
        buf = ida_bytes.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea) or b""
        h, r = scan_buffer(buf, seg.start_ea, None, name)
        hits += h
        rejected += r

    taken = set()
    func_refs, func_info = {}, {}
    for rec in hits:
        va = rec["va"]
        rec["refs"] = []
        for x in idautils.DataRefsTo(va):
            f = ida_funcs.get_func(x)
            rec["refs"].append({"ea": "0x%X" % x,
                                "func": idc.get_func_name(x) if f else None})
            if f:
                func_refs.setdefault(f.start_ea, set()).add(va)
                func_info[f.start_ea] = (idc.get_func_name(f.start_ea), f.end_ea - f.start_ea)
    getters = plan_getter_renames(func_refs, func_info) if rename else {}
    by_va = {r["va"]: r for r in hits}

    named = commented = renamed = 0
    for rec in hits:
        va, s = rec["va"], rec["string"]
        cur = ida_name.get_name(va) or ""
        user = ida_bytes.has_user_name(ida_bytes.get_flags(va))
        rec["name_old"] = cur
        rec["label"] = cur if user else unique_name("swchars_" + sanitize(s), taken)
        cmt = comment_text(rec)
        if not apply:
            continue
        if not user and ida_name.set_name(va, rec["label"], ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
            named += 1
        # type the object only if it contains no code
        if not any(ida_bytes.is_code(ida_bytes.get_flags(a))
                   for a in range(va, va + rec["size"], 4)):
            ida_bytes.del_items(va, ida_bytes.DELIT_SIMPLE, rec["size"])
            for a in (va, va + 8, va + 16, va + 24):
                ida_bytes.create_qword(a, 8)
            for i in range(rec["count"]):
                ida_bytes.create_oword(va + HEADER + i * ELEM, 16)
        old = idc.get_cmt(va, 1) or ""
        if COMMENT_TAG not in old:
            idc.set_cmt(va, (old + "\n" + cmt) if old else cmt, 1)
        for ref in rec["refs"]:
            x = int(ref["ea"], 16)
            old = idc.get_cmt(x, 0) or ""
            if COMMENT_TAG not in old:
                idc.set_cmt(x, (old + " | " + cmt) if old else cmt, 0)
                commented += 1

    getter_rows = []
    for fea, va in sorted(getters.items()):
        new = unique_name("str_" + sanitize(by_va[va]["string"]), taken)
        getter_rows.append({"func": "0x%X" % fea, "old": func_info[fea][0], "new": new,
                            "array": "0x%X" % va})
        if apply and ida_name.set_name(fea, new, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
            renamed += 1

    print("%s mode=%s arrays=%d rejected(large/[String])=%d getters=%d" %
          (tag, mode, len(hits), len(rejected), len(getter_rows)))
    for rec in hits[:20]:
        print("%s   0x%X n=%-3d refs=%-2d %s" % (tag, rec["va"], rec["count"], len(rec["refs"]),
                                                 json.dumps(rec["string"])))
    if apply:
        print("%s applied: labels=%d ref-comments=%d getter-renames=%d" %
              (tag, named, commented, renamed))
        # read-back spot check
        for rec in hits[:3]:
            print("%s   readback 0x%X name=%r cmt=%r" % (tag, rec["va"], ida_name.get_name(rec["va"]),
                                                         idc.get_cmt(rec["va"], 1)))
    if out_path:
        report = {"mode": mode, "arrays": [_jsonable(r) for r in hits],
                  "rejected": [_jsonable(r) for r in rejected], "getters": getter_rows}
        with open(out_path, "w") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
        print("%s wrote %s" % (tag, out_path))
    return hits, rejected, getter_rows


def _jsonable(rec):
    r = dict(rec)
    r["va"] = "0x%X" % r["va"]
    if "file_offset" in r:
        r["file_offset"] = "0x%X" % r["file_offset"]
    return r


def cli_main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("binary")
    ap.add_argument("--arch", default="arm64")
    ap.add_argument("--max-count", type=int, default=MAX_COUNT)
    ap.add_argument("--out", help="write JSON here instead of stdout")
    ap.add_argument("--text", action="store_true", help="print 'va  string' lines")
    a = ap.parse_args(argv)
    with open(a.binary, "rb") as fh:
        data = fh.read()
    hits, rejected = scan_macho(data, a.arch, a.max_count)
    if a.text:
        for r in hits:
            print("0x%X  %s" % (r["va"], json.dumps(r["string"], ensure_ascii=False)))
        for r in rejected:
            what = r.get("elements") if r["rejected"] == "string_array" else r.get("partial")
            print("0x%X  <rejected %s> %s" % (r["va"], r["rejected"],
                                               json.dumps(what, ensure_ascii=False)))
        return 0
    report = {"binary": a.binary, "arch": a.arch, "count": len(hits),
              "strings": [{"va": "0x%X" % r["va"], "file_offset": "0x%X" % r["file_offset"],
                           "section": r["section"], "count": r["count"], "string": r["string"]}
                          for r in hits],
              "rejected": [_jsonable(r) for r in rejected]}
    text = json.dumps(report, indent=1, ensure_ascii=False)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text + "\n")
        print("%d strings (%d rejected) -> %s" % (len(hits), len(rejected), a.out))
    else:
        print(text)
    return 0


def _in_ida():
    try:
        import idaapi  # noqa: F401
        return True
    except ImportError:
        return False


if __name__ == "__main__":
    if _in_ida():
        import idc
        ida_main(list(getattr(idc, "ARGV", [])[1:]))
        try:
            import ida_kernwin
            if ida_kernwin.cvar.batch:
                import ida_pro
                ida_pro.qexit(0)
        except Exception:
            pass
    else:
        sys.exit(cli_main())

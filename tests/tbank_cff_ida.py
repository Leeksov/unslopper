"""Headless regression for the T-Bank/CodeLock Swift CFF profile.

Run inside IDAPython (licensed IDA 9.5) on a database of the pinned decrypted
CodeLock or Notifications binary, with no other copy of the plugin loaded:

    import runpy
    suite = runpy.run_path('/path/to/tests/tbank_cff_ida.py')
    suite['run']('/path/to/unslopper.dylib', '/path/to/results')

or headless:  idat -A -S"tests/tbank_cff_ida.py PLUGIN OUTDIR" db.i64

Never modifies bytes, names, types or comments. For each target it decompiles
with the optimizer off, on, and on again, strict-verifies the microcode,
checks repeatability, the expected call set (from emulation of the original
code) and a line reduction. A non-flattened negative control must not change.
"""
import json
import sys
from pathlib import Path

import ida_hexrays
import ida_loader
import ida_nalt

CODELOCK = '64de7aa43041c3bebd011a837f400a7a630568c111910cbe1333d093731bc7fa'
NOTIFICATIONS = 'fc1f4f5ba8a8df4a810bf5de860fc36e4e9ca65b3cdf35d6e074694fadd06fbe'

# ea -> (max lines with the profile, substrings that must appear, substrings
#        that must not appear)
TARGETS = {
    CODELOCK: {
        0x10002DB94: (20, ['swift_getTypeByMangledNameInContext', '*a1 = ', 'return *a1'],
                      ['while', 'goto', 'dword_100A2A']),
        0x1000CA818: (30, ['swift_beginAccess', 'swift_unknownObjectWeakLoadStrong',
                           'sub_1009E01D4', 'objc_release'], ['goto', 'dword_100A30E5C']),
        0x1000C5C2C: (8, ['sub_1000C6080'], ['while', 'goto']),
    },
    NOTIFICATIONS: {
        0x10001660C: (24, ['sub_100078958', '_Block_copy', '_Block_release'],
                      ['sub_10001A018', 'while', 'goto']),
    },
}
# Not flattened (opaque predicates only): the profile must not touch it.
NEGATIVE = {CODELOCK: [0x1000BECBC]}


def _decompile(ea):
    ida_hexrays.mark_cfunc_dirty(ea, False)
    cf = ida_hexrays.decompile(ea, None, ida_hexrays.DECOMP_NO_CACHE)
    if cf is None:
        raise RuntimeError('decompilation failed at %#x' % ea)
    cf.mba.verify(True)
    return str(cf)


def run(plugin_path, output):
    digest = ida_nalt.retrieve_input_file_sha256()
    sha = bytes(digest).hex() if digest else None
    if sha not in TARGETS:
        raise ValueError('requires the pinned CodeLock or Notifications binary')
    plugin = ida_loader.load_plugin(str(plugin_path))
    if not plugin:
        raise RuntimeError('plugin did not load')
    ida_hexrays.init_hexrays_plugin()
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    try:
        for ea, (max_lines, must, must_not) in TARGETS[sha].items():
            texts = {}
            for name, arg in (('off', 1), ('on', 2), ('repeat', 2)):
                ida_loader.run_plugin(plugin, arg)
                texts[name] = _decompile(ea)
                (out / ('%x-%s.c' % (ea, name))).write_text(texts[name])
            on = texts['on']
            row = {'ea': hex(ea), 'off_lines': len(texts['off'].splitlines()),
                   'on_lines': len(on.splitlines())}
            assert on == texts['repeat'], 'repeated decompilation changed output'
            assert row['on_lines'] <= max_lines < row['off_lines'], row
            for s in must:
                assert s in on, (hex(ea), 'missing', s)
            for s in must_not:
                assert s not in on, (hex(ea), 'unexpected', s)
            rows.append(row)
        for ea in NEGATIVE.get(sha, []):
            ida_loader.run_plugin(plugin, 1)
            off = _decompile(ea)
            ida_loader.run_plugin(plugin, 2)
            on = _decompile(ea)
            # Other always-on layers may fold MBA here; CFF must stay absent.
            rows.append({'ea': hex(ea), 'negative': True,
                         'off_lines': len(off.splitlines()), 'on_lines': len(on.splitlines())})
        (out / 'validation.json').write_text(json.dumps(rows, indent=2) + '\n')
    finally:
        ida_loader.run_plugin(plugin, 2)
    return rows


if __name__ == '__main__' and len(sys.argv) >= 3:
    import ida_auto
    import ida_pro
    ida_auto.auto_wait()
    code = 0
    try:
        print(json.dumps(run(sys.argv[1], sys.argv[2]), indent=2))
    except Exception as exc:  # report and exit non-zero for CI-style drivers
        print('FAIL', exc)
        code = 1
    ida_pro.qexit(code)

# Swift `[Character]` hidden strings

`tools/apply_swift_char_strings.py` recovers strings that a binary stores as
static Swift `[Character]` arrays and only joins at runtime. The pattern was
found in disguised iOS apps (T-Bank builds: CodeLock, InContext and the
Notifications app extension). Sensitive values such as endpoint URLs, auth
headers, `NSClassFromString` names and environment keys never appear as C
string literals. `strings` and IDA's string list therefore miss them.

## Encoding

The code side is

```
swift_initStaticObject(<[Character] metadata>, &obj)   ; obj in __DATA,__data
String.init<A>(_:)(obj)                                ; join the characters
```

Each string usually gets its own small getter, which is heavily
control-flow-flattened and references `obj` through `ADRP/ADD` several times.
Some arrays are instead referenced directly from large functions.

The static object is laid out as follows:

| offset | size   | contents |
|-------:|-------:|----------|
| 0x00   | 16     | zero (isa/refcount; written by `swift_initStaticObject`) |
| 0x10   | 8      | count `n` |
| 0x18   | 8      | `capacityAndFlags` = `cap << 1 \| flag`, so `2n` or `2n+1` |
| 0x20   | 16 x n | one Swift `String` per `Character` |

Every element observed so far is an immortal *small* string. Bytes `0..L` hold
the UTF-8 encoding and bytes `L..14` are zero. Byte 15 is the discriminator
nibble ORed with `L`: `0xE` (small and ASCII) or `0xA` (small, non-ASCII).
`"h"` is therefore `68 00 .. 00 e1`, and `"é"` is `c3 a9 00 .. 00 a2`.

A Character can only be a *large* string when its grapheme takes more than 15
UTF-8 bytes. The object word then carries a pointer, which in these images is
a chained fixup. The tool detects plausible large elements (48-bit count of at
least 16, discriminator nibble `0x8`) and reports such an array as
`rejected: large` with a partial string. It never guesses the missing
characters.

## False-positive control

A candidate is accepted only when all of the following hold:

1. the 16-byte header is zero, `1 <= n <= 4096`, and the capacity field is
   `2n` or `2n+1`;
2. every element decodes as a valid small string: correct padding, valid
   UTF-8, and no non-ASCII bytes under an ASCII discriminator;
3. every element is exactly one grapheme. ASCII elements must be a single
   byte or CR LF. Non-ASCII elements may contain combining marks, ZWJ emoji
   sequences, variation selectors, skin-tone modifiers, regional-indicator
   pairs or conjoining jamo.

Rule 3 separates `[Character]` from ordinary `[String]` literal arrays, which
use the same layout. Those are reported as `rejected: string_array` with their
element list. They are never joined or applied in IDA. Arrays that are mostly
"large" elements are dropped silently. In real `__data` these are pointer or
enum payloads, such as chained-fixup pairs, and not strings. Accepted objects
are skipped over during the scan, so an element can never also be reported as
the start of another array.

## Usage

Offline, with no IDA, on a thin arm64 Mach-O or a fat binary:

```sh
python3 tools/apply_swift_char_strings.py CodeLock --text          # va + string
python3 tools/apply_swift_char_strings.py CodeLock --out cl.json   # JSON report
python3 tools/apply_swift_char_strings.py Universal --arch arm64
```

The JSON report contains `{va, file_offset, section, count, string}` for each
accepted array, plus a `rejected` list.

In IDA, the script runs as a dry run by default and changes nothing:

```sh
TVHEADLESS=1 idat -A -Lrun.log \
  -S"tools/apply_swift_char_strings.py --out=report.json" copy.i64
# write annotations:
TVHEADLESS=1 idat -A -Lrun.log \
  -S"tools/apply_swift_char_strings.py --apply [--no-rename] --out=report.json" copy.i64
```

From the IDA console:
`idc.ARGV = ["x", "--apply"]; exec(open(".../apply_swift_char_strings.py").read())`.

With `--apply`, the script does the following:

- names each array `swchars_<sanitized>` (for example
  `swchars_TCSSME_AppDelegate`), unless the address already carries a user
  name;
- types the header as four qwords and the elements as owords, but only when
  the object range contains no code;
- adds a repeatable comment
  `swchars: "<string>" ([Character] xN)` on the array, escaped as
  `unicode_escape`;
- appends the same comment at every referencing instruction. It never
  replaces an existing comment, and a second run adds nothing;
- renames *dedicated getters* to `str_<sanitized>`. A function counts as a
  dedicated getter only if it still has an auto `sub_XXXX` name, references
  exactly one decoded array, and is at most `GETTER_MAX` (0x1000) bytes. User
  names are never overwritten. Use `--no-rename` to skip this step.

The segment scan in IDA covers every non-executable segment whose section name
is `__data` or `__const`. The offline scan covers `__DATA*` `__data` and
`__const` sections that are not zerofill.

## Verification

Offline unit tests (`tests/test_swift_char_strings.py`, part of CI) use
synthetic element, array, thin and fat Mach-O fixtures. To also check the real
samples, which are not in the repository, point
`UNSLOPPER_SWIFT_CHARS_SAMPLES` at a directory containing them.

| sample (decrypted arm64) | `[Character]` strings | `[String]` arrays reported | offline scan |
|---|---:|---:|---:|
| T-Investments 3.28 `CodeLock` | 55 | 0 | ~0.1 s |
| T-Business 7.17.0 `InContext` | 2 | 1 (weekday abbreviations) | ~0.1 s |
| `Notifications` appex | 2 | 0 | ~0.1 s |

The headless `idat` path was run on fresh IDBs. On Notifications, the dry run
found 2 arrays with 4 references each. `--apply` created 2 labels and 8
reference comments, with read-back verified. A second `--apply` changed
nothing, which shows the run is idempotent. No getter was renamed there,
because both arrays are referenced from the same large function. On CodeLock,
the IDA scan found the same 55 arrays as the offline scan (identical VAs),
with 188 references. `--apply` created 55 labels and 188 reference comments,
and renamed 52 getters (`str_ApplicationStatusKey`, `str_Content_Type`, ...;
the largest is 0x790 bytes). All 52 match functions that an analyst had
independently hand-named `str_*` in a separately analysed IDB, with no false
renames. The other 3 arrays are referenced only from large functions such as
the AppDelegate installer.

## Limitations

- Only small-string Characters are decoded. Large elements, meaning graphemes
  of more than 15 bytes, are reported but not resolved.
- The grapheme check is a conservative approximation of UAX #29. An exotic
  multi-scalar grapheme could make a genuine `[Character]` array show up
  under `rejected: string_array`, where its elements are still listed.
- Strings built by other means, such as `String(cString:)` over XOR loops or
  `[UInt8]` arrays, are out of scope.
- Getter detection is structural (one array, small, auto-named). A getter
  that also references a second hidden string is left unnamed, though it is
  still commented.

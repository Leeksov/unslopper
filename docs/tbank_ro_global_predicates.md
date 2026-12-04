# T-Bank read-only global opaque predicates

The obfuscator used in T-Bank's disguised iOS apps (the T-Investments wrapper
`CodeLock` and its `Notifications.appex`) builds opaque predicates from pairs
of 32-bit globals in `__DATA,__data`:

```c
((1613506656 * ((dword_100A2AF00 - dword_100A2AF04) & 0x553E57A)) & 0x91CD5D80) > 0x2418A872
((dword_100A2AFB8 ^ dword_100A2AFBC ^ 0x8A08C00) & 0x8AA08C00 | 0x754973A6) >= 0x57BCC3BC
(509938632 * (dword_100A2AF28 ^ dword_100A2AF2C) - 635101480) / 0xF21774C8 >= 0xCC91AFE4
```

The predicates drive CFF state selection (`v = cond ? A : B` / `CSEL`) and
bogus control flow (`while (pred) ;`, `do { duplicate } while (pred)`,
duplicated code under `if (pred)`). The segment is writable, so Hex-Rays must
treat each load as unknown. In practice every pair has a fixed file value and
is loaded only by the function that uses it, so each predicate is constant.

## Pass

`src/passes/ro_global_fold.{h,cpp}` replaces a global load with its file value
when the IDB shows that the slot is immutable. The decision rules are in the
SDK-free header `src/passes/ro_global_rules.h` and tested offline by
`tests/test_ro_global_rules.cpp`.

A load of `size` bytes at `ea` is folded only if all of these hold:

1. **Shape.** `size` is 1, 2, 4 or 8, naturally aligned, and inside one
   8-byte-aligned pair. Hex-Rays narrows `(uint8_t)dword_X` to a 1-byte read.
2. **For every 4-byte slot touched, and for that slot's pair partner
   (`ea ^ 4`):**
   - The slot is in a `SEG_DATA` segment with loaded bytes. BSS, extern and
     code segments are rejected.
   - No fixup or rebase overlaps the 8-byte pair, so dyld cannot rewrite it.
   - The slot is its own item, or part of an item no larger than the pair.
     Members of larger arrays or structs are rejected.
   - Every cross-reference to any byte of the slot is either a `dr_R` read
     from an instruction, or a `dr_O` from an ARM64 `ADRP` (a page base, the
     first half of `ADRP+LDR`). A write (`dr_W`) rejects the slot. So does a
     `dr_O` from anything else, such as `ADD`/`ADRL`, where the address is
     taken and may escape. Data-to-data references and unknown kinds also
     reject it.
   - Every one of those references comes from the function being decompiled.
   - There is at least one read.

The pair-partner requirement is deliberately conservative: a lone dword that
merely looks private is left alone.

### Where it runs

| Hook | What it does |
|---|---|
| `optblock_t::func` at `MMAT_LOCOPT` / `GLBOPT1` / `GLBOPT2` | Runs first, before the opaque/MBA layer and before CFF recovery. Replaces `mop_v` reads, `ldx seg, &global` sub-expressions, and top-level `ldx` (rewritten as `mov #k, dst`). It is covered by the plugin's one strict `verify(true)`. |
| `hxe_glbopt` | Catches loads that only become constant-addressed during global optimization. Example: an `ADRP` hoisted out of a loop, so at LOCOPT the load is still `ldx [x8+#off]`. After a change it runs its own strict verify and returns `MERR_LOOP`, which makes Hex-Rays restart optimization. Bounded to 3 restarts per decompilation. A failed verify returns `MERR_BADBLK` (decompilation fails, no INTERR). |

The pass only swaps operands. It never edits the CFG. Hex-Rays' own constant
folding, including unsigned division, 64-bit multiply-high and truncation,
then reduces each predicate to a constant and removes the dead edge. No extra
arithmetic rules were needed: across all tested functions, no condition was
left comparing two literals.

Disable with `UNSLOP_NO_ROGLOBAL=1`. `UNSLOP_LOG=4` logs each folded load
(`ro-global: <ea>.<size> -> 0x<value>`). Action `4` reports a per-function
`roglobal` count.

### API for other passes

```cpp
#include "ro_global_fold.h"
namespace unslop {
bool ro_global_enabled();                                   // !UNSLOP_NO_ROGLOBAL
bool ro_global_constant(ea_t ea, int size, ea_t func_ea,    // IDB proof only,
                        uint64_t *value);                   // no microcode edits
int  fold_ro_global_loads(mba_t *mba);                      // idempotent; no verify
}
```

`fold_ro_global_loads` is safe to call again from a CFF profile before its own
analysis. It finds nothing to do when the plugin has already folded the
function. The caller owns `mark_chains_dirty()` and the strict verify.

## Results (IDA 9.5.0.261026, fresh headless IDBs)

Each function was decompiled with the plugin OFF and then ON in the same
process (`load_and_run_plugin("unslopper", 1|2)`). The metrics are totals over
the pseudocode text.

| Sample | Functions | Changed | F5 failures (OFF/ON) | `dword_` refs | `while` | `if` | Lines | Plugin errors |
|---|---:|---:|---|---|---|---|---|---:|
| Notifications (all functions) | 198 | 104 | 0 / 0 | 3,682 → 0 | 607 → 256 | 4,257 → 2,180 | 36,726 → 25,498 | 0 |
| CodeLock, 400 functions from `0x10002D000` | 400 | 391 | 0 / 0 | 13,468 → 33 | 3,182 → 1,173 | 12,795 → 6,504 | 168,499 → 128,280 | 0 |
| CodeLock, 300 functions from `0x100400000` | 300 | 297 | 0 / 0 | 10,353 → 14 | 2,511 → 802 | 9,781 → 4,947 | 111,751 → 79,746 | 0 |

There were zero verify failures and zero INTERRs. No function grew in lines
or `dword_` references. One function grew in `goto`s: CodeLock `0x1004EE6CC`
went from 5 to 6, while its lines dropped from 142 to 99 (see Limitations).
The remaining `dword_` references were checked by hand: page-base symbols
such as `&dword_100A2C000` (address computations, not loads), an `ADRL`-taken
table in `__const`, and one partner mistyped as a string.

With `UNSLOP_NO_ROGLOBAL=1`, Notifications keeps all 3,682 `dword_`
references, so the switch works. Repeating F5 three times per function was
unstable for 27 Notifications functions with the plugin ON. With the plugin
OFF, 29 functions were unstable, a superset of those 27. This is
Hex-Rays/type-propagation drift that this pass does not introduce.

Selected functions:

- `CodeLock` `0x10018D5A0` (`initializeBufferWithCopyOfBuffer for
  RoundResult`): four nested opaque loops containing three duplicated copies
  collapse to `*result = *a2; return result;`. Two of its pairs only fold at
  `hxe_glbopt`.
- `CodeLock` `0x10007F50C` (bogus control flow, no dispatcher): 419 → 209
  lines; `dword_` 80 → 0; `while` 27 → 3. The remaining `while(1)` is
  explained under Limitations.
- `CodeLock` `0x1000C5C2C`: 109 → 40 lines. The remaining state loop has
  constant transitions only.
- `CodeLock` `0x10002DB94` and `0x1000CA818`: all 48 predicate loads fold. The
  CFF dispatcher itself, a memory state variable written through a pointer,
  remains for CFF recovery.
- `Notifications` `0x10001660C` and `0x100004000`: the dispatcher remains, but
  every transition is now a constant. The bogus duplicated
  `NotificationService_didReceive_impl` calls drop from 4 to 1.

## Limitations

- **IDB completeness is assumed.** The proof rests on IDA's xrefs. A write
  through a pointer computed in a way IDA cannot resolve would not be seen.
  The pair, single-function and ADRP-only shape makes this very unlikely for
  these obfuscator-generated globals, but it is not a runtime guarantee. Use
  `UNSLOP_NO_ROGLOBAL=1` to compare.
- **Constants spilled to the stack are not followed.** In `0x10007F50C` one
  predicate result is stored to a stack slot (`LODWORD(v63) = 0x4414A774`) and
  tested after several calls, in a frame with dynamic `alloca`-style
  allocation. Hex-Rays does not propagate it, and this pass does not do memory
  constant propagation, so one bogus `while (1) { ... if (v63 <= 0xBA241B0B)
  break; duplicate }` remains.
- **Misnamed partners.** If IDA has typed a pair partner as a string or a
  larger item (seen once in CodeLock, `dword_100A2B5C8` next to `aI`), the
  slot fails the item rule and is left alone.
- **Shared CSEL tails.** When several dispatcher cases jump to one shared
  `if (flag) v = alt;` block, each with a different constant flag (as in
  `0x1004EE6CC`), Hex-Rays cannot fold the join. The constants are known per
  incoming edge, but resolving them is CFF recovery's job.
- CFF dispatchers are not removed by this pass. It only makes their
  transitions constant for CFF recovery.

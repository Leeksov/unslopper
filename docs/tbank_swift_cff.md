# T-Bank / CodeLock Swift CFF

`src/profiles/tbank_swift.cpp` recovers the control-flow flattening used in
T-Bank's disguised iOS applications (the `CodeLock` T-Investments wrapper and
its `Notifications` app extension). `src/passes/frame_alias.cpp` adds the
stack-slot promotion that the profile, and Hex-Rays, need to see through the
obfuscator's pointer-indirected stack variables. Both run inside the normal
F5 pipeline; no IDB bytes, names or comments are changed.

Disable the profile with `UNSLOP_NO_TBANK=1`. Per-function results are part
of plugin action `4` (`[unslop-tbank] {...}` lines).

## The obfuscation

Pseudocode of CodeLock `0x10002DB94` without the profile (845 lines):

```c
v132 = ((1613506656 * ((dword_100A2AF00 - dword_100A2AF04) & 0x553E57A)) & 0x91CD5D80) > 0x2418A872;
v125 = -1291593714;                 // 32-bit state variable on the stack
v124 = &v125;                       // state is written through this alias
do {
  while (v125 <= -658643416) {      // signed-compare BST ...
    if (v125 > -1291593715) { ...
      if (v125 == -1291593714) {
        while ((__int64)&v122 > (__int64)v123) v122 = 0;   // stack probe
        v131 = v123;                // MBA scratch pointer
        v4 = !v132; v5 = 523540781; v6 = 523511597;
LABEL_3: if (!v4) v5 = v6;          // CSEL next state, shared tail
LABEL_5: *v124 = v5;                // state store through the alias
      } ...
      case -937673391:              // real block, arithmetic hidden in memory
        *v131 = v66; v67 = *v131; *v131 = a2; ... *v131 = ~*v131; ...
        *a1 = swift_getTypeByMangledNameInContext(v90, v65, 0, 0);
        *v124 = -1296497880;
  ...
} while (v125 != 622516937);        // exit state
```

* a nested signed BST (`jle/jg` against constants) ending in equality leaves
  and small switches; ~50 states, 4-5 real blocks, the rest trampolines and
  opaque-guarded self loops;
* exit through `while (state != EXIT)`;
* next state written as `*alias = v`, `alias` a stack slot set once to
  `&state`; two-way next states selected by CSEL at shared tails;
* opaque predicates over pairs of `__data` dwords that nothing writes;
* MBA spread through a stack scratch buffer (`v131 = v123`), so Hex-Rays
  cannot forward the stores and loads;
* in some functions the alias is copied into a scratch register before the
  store (`mov %alias, x8 ... stx w9, cs, x8` at a shared tail).

The same function with the profile (verified against an emulation of the
original code, see below):

```c
const Swift::Metadata *__swiftcall sub_10002DB94(const Swift::Metadata **a1, const char *a2)
{
  const Swift::Metadata *TypeByMangledNameInContext;

  if ( *a1 != nullptr )
    return *a1;
  TypeByMangledNameInContext = swift_getTypeByMangledNameInContext(
                                 typeNameStart: &a2[(int)*(_QWORD *)a2],
                                 typeNameLength: *(__int64 *)a2 >> 32,
                                 context: nullptr,
                                 genericArgs: nullptr);
  *a1 = TypeByMangledNameInContext;
  return TypeByMangledNameInContext;
}
```

## Why the existing engines did not apply

* `core/stack_jtbl`'s equality planner only accepts `jz/jnz` chains, treats
  every `stx` and call as a full fact barrier, and never reads globals.
  Here the dispatcher is ordered (`jg/jle`), the state is stored through a
  pointer (`stx`), and the opaque predicates need IDB globals.
* The generic emulated-BST path found the tree (`identity register-BST`) but
  rejected it: "comparison tree has instructions whose effects a direct edge
  would skip".
* Hex-Rays itself treats every stack location at or above the lowest
  address-taken offset as aliased, so `*v124 = x` is never seen as a write of
  `v125`, and the scratch-buffer stores are never forwarded.

## Design

### 1. Detection (`find_bst`)

Clean compare blocks (only NOPs before the tail) whose tail compares one 4- or
8-byte stack slot with a constant (`jz jnz jg jge jl jle ja jae jb jbe`) are
grouped by slot. Exactly one group must have at least four distinct constants,
at least one ordered compare (the BST hallmark, so pure equality chains stay
with `stack_jtbl`) and a block with three or more predecessors. Every block of
the group is a dispatcher boundary. The profile runs after `stack_jtbl` and
only at GLBOPT1.

### 2. Frame-alias promotion (`passes/frame_alias`)

For every variable `A` (stack slot or register) defined by `mov &S, A`:

* all direct definitions are `mov &S, A` with the same `S`;
* every use is the address of an `stx`/`ldx`, or a whole-register copy
  `mov %A, R` whose every later use (forward walk until `R` is redefined) is
  again an access address;
* `A`'s own address is never taken, and `A` is outside the escape intervals;
* (promotion only) every use is covered by a definition on all paths from
  the entry, and each access through a copy `R` sees only such copies as
  reaching definitions (backward walk).

Then `stx x, sel, A` becomes `mov x, %S` and `ldx sel, A` becomes `%S`: the
identical access spelled directly. A pointer variable meeting the first three
conditions but not coverage is *confined*: `S` does not escape, but any
indirect store may write it. Promotion runs before planning (the state alias,
defined in the entry block, is covered there) and again after the rewrite,
when the entry state's definitions of the scratch pointer dominate their uses.

Escape model. Frame addresses flowing anywhere other than confined pointer
variables, direct access addresses, comparisons or `&S - n` (Swift's dynamic
stack allocation, which addresses memory below `S`) escape. An escaping `&S`
reaches `[S, next)`, where `next` is the next distinct referenced stack offset
(another directly accessed slot or address-taken object): the decompiler's own
lvar assumption that distinct referenced offsets are distinct objects. This is
needed because Swift passes the MBA scratch buffer to `swift_beginAccess`,
which would otherwise taint every slot above it. The cosmetic dead-store
cleanup (below) uses the stricter monotone model (`minstkref`-style) for
everything except the profile's own scaffolding slots.

### 3. Context planner

Derived from `stack_jtbl`'s all-or-nothing planner: a finite graph of
`(block, facts)` contexts is built from the entry; a dispatcher context must
resolve the selector to one successor, otherwise the whole function is left
unchanged. Changes:

* **Demand.** `needC` (scalars feeding the next state, kept with any value)
  is seeded at the dispatcher and now flows *through* the side-effect-free
  compare blocks: next-state constants are sometimes computed in one state
  and consumed by a CSEL after the dispatcher. `needQ` (operands of every
  non-dispatch conditional) keeps only values with *constant provenance*:
  derived from literals and proven read-only globals and read back through
  single-definition non-aliased stack slots, or derived from a read-only
  global. Loop-carried values (`i = i + 1` reads a multiply defined
  variable) never qualify, so real loops are not unrolled.
* **Precise clobbers.** Calls kill only the registers in their may-def list
  (spoiled set) and aliased stack slots; indirect stores kill aliased and
  confined slots; registers survive `stx`. The original planner cleared all
  facts at both.
* **State address tracking.** `&state` is a fact (`addr`) that is never
  projected out of a context key. A store through any variable holding it is a
  precise state write. Any other use (call argument, arithmetic, stored as
  data) aborts planning (`state_address_escapes`), and so does losing such a
  fact to a clobber or a partial overwrite (the pointer could survive
  untracked). This handles the register copies that no path-insensitive
  proof can confine in the flattened graph.
* **Opaque predicates.** Global reads are folded only after
  `global_is_read_only` (`core/tbank_logic.h`): every byte initialized, a
  non-executable, non-pointer section (no `__got`, `__objc_*`, `__bss`...), no
  fixup within the preceding 7 bytes, no data reference, no write xref within
  `[ea-15, ea+size)`, and every code xref an address materialization or load
  (`adrp/add/ldr...`). A non-dispatch conditional whose condition evaluates
  in its context becomes a `goto`.
* **Frame-address comparisons** (the stack-probe loop `&v122 > v123`) are
  ordered by their frame offsets.

### 4. Emission and verification

The plan is emitted exactly as in `stack_jtbl` (cloned blocks, direct gotos,
conditional fallthrough bridges, Hex-Rays DCE for the originals). Before the
live array is touched, the plan plus the post-rewrite promotion are emitted
on a detached serialized copy, which must pass `verify(true)`, then a full
`optimize_global()` run (Hex-Rays raised INTERR 50342 on one candidate graph
that passed `verify`), then `verify(true)` again. If the detached run fails
with constant-provenance literals, planning is retried with the narrower
global-only model. The plugin's single strict verify still follows.

At GLBOPT2, for functions rewritten at GLBOPT1, side-effect-free direct stores
to never-read, non-escaping slots are removed (`drop_dead_frame_stores`): the
dead `v125 = state` stores, the alias definitions and the final scratch-buffer
store that Hex-Rays keeps because it considers those slots aliased.

### 5. MBA rules

Two identities were added to `passes/mba_simplify.cpp` (all functions):
`(~x | y) + x + 1 -> x & y` (any association of the three addends) and
`a - (c * z) -> a + ((-c) * z)` for negative constants, and the node-level
rewrite loop retries up to four times, so the existing `(x ^ y) + 2*(x & y)
-> x + y` rule fires on its result. Together they fold the scratch-buffer
chain of `0x10002DB94` to `a2 + (int32)*a2`.

## Safety assumptions (be explicit)

* Distinct referenced stack offsets are distinct objects (bounded escape
  model; also Hex-Rays' lvar assumption). A callee writing past the end of an
  escaped object into a separately referenced slot would invalidate facts.
* `&S - n` addresses a dynamic allocation below `S` and is not used to
  reach `S` or higher slots.
* A global with no write xref, fixup or data reference is not written at run
  time. Code that writes it through a computed address IDA did not resolve
  would invalidate the folding.
* Everything else is proven per function, and every rewrite is verified as
  described above. Unresolved selectors, escapes or budget overruns leave the
  dispatcher in place (frame-alias promotion, a pure access respelling, may
  still be applied).

## Ground truth

* `0x10002DB94`: emulating the original with `*a1 == NULL` performs exactly
  one call, `swift_getTypeByMangledNameInContext` at `0x10002F7BC`, with
  `x0 = a2 + (int32)*a2` and `x1 = *a2 >> 32`, stores the result to `*a1` and
  returns it; with `*a1 != NULL` it returns `*a1` without a call. The output
  above is exactly that.
* Notifications `0x10001660C`: emulating the original (all imports stubbed)
  calls `_Block_copy` x2, `objc_retain` x2, `sub_100078958`, `_Block_release`
  x2, `objc_release` x2 and returns; the 18-line output is that sequence.
* CodeLock `0x1000CA818` becomes
  `if (captured_bool && weak_self) j_AppDelegate_installDonorAppDelegate()`
  (`sub_1009E01D4`), and `0x1000C5C2C` becomes
  `return sub_1000C6080(result & 1, self);`.

## Results

Headless IDA 9.5 (`idat`, fresh databases, isolated `IDAUSR`), every
non-thunk function decompiled once per configuration in one session: OFF (no
plugin), upstream `792d324`, and this branch. CodeLock SHA-256
`64de7aa43041c3bebd011a837f400a7a630568c111910cbe1333d093731bc7fa`,
Notifications `fc1f4f5ba8a8df4a810bf5de860fc36e4e9ca65b3cdf35d6e074694fadd06fbe`.

| | CodeLock | Notifications |
|---|---:|---:|
| functions decompiled | 2455 | 105 |
| deflattened (`complete`) | 1435 | 86 |
| pseudocode lines of those, OFF / upstream | 547,164 / 547,096 | 33,602 / 33,576 |
| pseudocode lines of those, this branch | 33,140 | 1,563 |
| `goto`s in those, OFF -> branch | 20,374 -> 66 | 1,426 -> 5 |
| `no_signed_bst` (not flattened, mostly opaque-predicate-only) | 526 | 17 |
| `input_block_limit` (fewer than 6 blocks) | 250 | 1 |
| `state_address_escapes` (left unchanged) | 2 | 0 |
| `trial_verifier_rejected` (left unchanged) | 1 | 0 |
| decompilation failures, OFF / branch | 17 / 17 (same functions) | 0 / 0 |
| plugin verify failures | 0 | 0 |
| total decompile time, OFF / branch | 799 s / 593 s | 41 s / 31 s |

Reference functions: `0x10002DB94` 845 -> 14 lines, `0x1000CA818` 446 -> 23,
`0x1000C5C2C` 109 -> 4, InitFunc_0 `0x10000ABF4` 1817 -> 143, Notifications
`0x10001660C` 167 -> 18. Largest: `0x10043B99C` 7308 -> 41, `0x1007C7C80`
5487 -> 112, `0x1003F2C28` 5380 -> 88. `0x10027C474` (3615 lines, a Boolean
state machine) becomes `(a1 & 1) == (a2 & 1)`; emulating the original for
all four inputs gives the same truth table.

No function had more lines than OFF in Notifications. In CodeLock, 7 of 2455
had 3-43 more lines than OFF; all are functions the profile did not touch,
and decompiled again in isolation they match upstream (the differences are
callee prototypes/casts that depend on what was decompiled earlier in the
same session).

INTERR. No user-visible decompilation failed. Hex-Rays raised INTERR 50342
inside the detached `optimize_global()` trial for two CodeLock candidate
graphs (`0x10030559C` at level 0, then accepted at level 1; `0x1007A6B4C` at
both levels, left flattened). The trial exists exactly to catch this.

Compatibility with `tbank-ro-global` (`9e9f291`, which folds the read-only
global loads before CFF): merged locally in a throwaway worktree, the 86
Notifications CFF functions deflatten to the same 1,563 lines, the CodeLock
reference functions are unchanged, 0 verify failures, 0 INTERR. When merging,
its `hxe_glbopt` late fold must also return early while
`tbank_trial_active()` is set (as the optimizer callback does).

Remaining limits: two CodeLock functions keep a stack slot that may hold the
state address across a call or an indirect store (`state_address_escapes`);
one candidate graph is rejected by the downstream trial; non-flattened
opaque-predicate code is left to the read-only-global pass; MBA residue
outside the scratch-buffer pattern remains (e.g. Notifications
`0x100030290`). `UNSLOP_MAX_BLOCKS`-sized and >2000-block functions are not
attempted by this profile.

## Tests

* `tests/test_tbank_logic.cpp` (CI, no IDA): signed/unsigned compares at
  width, an opaque predicate of `0x10002DB94` with the real global values,
  the read-only-global proof, both escape models and def coverage.
* `tests/tbank_cff_ida.py`: headless IDA harness (licence required) that
  decompiles a function list with and without the plugin and checks the
  expected call sets and line reductions for the four reference functions.

#pragma once
// IDA-independent decision logic for the T-Bank/CodeLock CFF profile and the
// frame-alias promotion pass. Everything here is pure so that it can be unit
// tested offline (tests/test_tbank_logic.cpp) without an IDA licence.
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace unslop {
namespace tbank {

inline uint64_t width_mask(int bytes)
{
  return bytes >= 8 ? ~uint64_t(0) : (uint64_t(1) << (bytes * 8)) - 1;
}

inline int64_t sign_extend(uint64_t v, int bytes)
{
  if (bytes >= 8) return int64_t(v);
  uint64_t sign = uint64_t(1) << (bytes * 8 - 1);
  v &= width_mask(bytes);
  return int64_t((v ^ sign) - sign);
}

// Comparison kinds shared by microcode set*/j* opcodes.
enum class Cmp { EQ, NE, UGE, ULT, UGT, ULE, SGT, SGE, SLT, SLE };

// Evaluate a comparison at operand width `bytes` (1..8). Hex-Rays compares
// operands of identical size; signed predicates sign-extend at that width.
inline bool compare(Cmp c, uint64_t a, uint64_t b, int bytes)
{
  uint64_t m = width_mask(bytes);
  uint64_t ua = a & m, ub = b & m;
  int64_t sa = sign_extend(a, bytes), sb = sign_extend(b, bytes);
  switch (c)
  {
  case Cmp::EQ: return ua == ub;
  case Cmp::NE: return ua != ub;
  case Cmp::UGE: return ua >= ub;
  case Cmp::ULT: return ua < ub;
  case Cmp::UGT: return ua > ub;
  case Cmp::ULE: return ua <= ub;
  case Cmp::SGT: return sa > sb;
  case Cmp::SGE: return sa >= sb;
  case Cmp::SLT: return sa < sb;
  case Cmp::SLE: return sa <= sb;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Read-only global proof. A global may be folded to its IDB bytes only when
// nothing in the database can write it: initialized bytes, a plain data
// section, no relocation/fixup, no data-to-data pointer, no write xref near
// it, and every code reference is a load or an address materialization.
struct GlobalRef
{
  bool from_code = false;   // xref source is an instruction
  bool is_write = false;    // dr_W
  bool is_offset = false;   // dr_O
  std::string mnem;         // source instruction mnemonic, lower-case
};
struct GlobalFacts
{
  bool loaded = false;      // every byte is initialized in the IDB
  bool executable = false;  // segment has X permission
  bool fixup = false;       // a fixup/relocation overlaps the bytes
  std::string segment;      // segment name
  std::vector<GlobalRef> refs; // xrefs to [ea-15, ea+size)
};

inline bool pointer_like_section(const std::string &s)
{
  static const char *bad[] = {
    "__got", "__auth_got", "__la_symbol_ptr", "__nl_symbol_ptr", "__auth_ptr",
    "__mod_init_func", "__mod_term_func", "__bss", "__common", "__thread_vars",
    "__thread_data", "__thread_bss", ".got", ".got.plt", ".bss", ".init_array",
    ".fini_array", ".data.rel.ro", "__objc_selrefs", "__objc_classrefs",
    "__objc_superrefs", "__objc_ivar", "__objc_data", "__objc_const",
  };
  for (const char *b : bad)
    if (s == b) return true;
  return s.rfind("__objc_", 0) == 0;
}

inline bool load_or_address_mnemonic(const std::string &m)
{
  static const char *ok[] = {"ldr", "ldrsw", "ldrb", "ldrh", "ldrsb", "ldrsh",
                             "ldur", "ldursw", "ldp", "ldpsw", "adrp", "adr",
                             "add", "adrl", "lea"};
  for (const char *o : ok)
    if (m == o) return true;
  return false;
}

inline bool global_is_read_only(const GlobalFacts &g)
{
  if (!g.loaded || g.executable || g.fixup || g.segment.empty()
    || pointer_like_section(g.segment))
    return false;
  for (const auto &r : g.refs)
  {
    if (r.is_write || !r.from_code) return false;
    if (!load_or_address_mnemonic(r.mnem)) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Frame escape model. A stack location is aliasable when any escaping frame
// address lies at or below its last byte (the same monotone model Hex-Rays
// uses for minstkref): pointer arithmetic is assumed never to cross from one
// frame object into a lower one. `min_escape < 0` means nothing escapes.
inline bool slot_may_alias(int64_t off, int size, int64_t min_escape)
{
  return min_escape >= 0 && off + size > min_escape;
}

// Bounded escape model: an escaping frame address &S reaches [S, next), where
// `next` is the lowest distinct referenced stack offset above S (another
// directly accessed slot or address-taken object). This is the decompiler's
// own lvar assumption: distinct referenced stack offsets are distinct
// objects. Offsets without a referenced successor extend to `frame_end`.
struct Interval { int64_t lo, hi; };
inline std::vector<Interval> escape_intervals(const std::vector<int64_t> &escapes,
                                              const std::set<int64_t> &boundaries,
                                              int64_t frame_end)
{
  std::vector<Interval> out;
  for (int64_t e : escapes)
  {
    auto it = boundaries.upper_bound(e);
    int64_t hi = it == boundaries.end() ? frame_end : *it;
    if (hi <= e) hi = e + 1;
    out.push_back({e, hi});
  }
  return out;
}
inline bool slot_in_intervals(int64_t off, int size, const std::vector<Interval> &ivls)
{
  for (const auto &i : ivls)
    if (off < i.hi && i.lo < off + size) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Def coverage for alias promotion. Given a CFG (succ lists, entry 0) and the
// set of blocks that contain a defining instruction of the alias variable,
// returns, per block, whether control can reach that block's entry along a
// path from the function entry that has executed NO definition yet. A use is
// covered iff its block is not "uncovered at entry", or a definition precedes
// the use inside the same block.
inline std::vector<bool> uncovered_at_entry(const std::vector<std::vector<int>> &succ,
                                            const std::set<int> &def_blocks,
                                            int entry = 0)
{
  std::vector<bool> unc(succ.size(), false);
  if (entry < 0 || entry >= int(succ.size())) return unc;
  std::vector<int> work{entry};
  unc[entry] = true;
  while (!work.empty())
  {
    int b = work.back();
    work.pop_back();
    if (def_blocks.count(b)) continue; // leaving b, a definition has executed
    for (int s : succ[b])
      if (s >= 0 && s < int(succ.size()) && !unc[s])
      {
        unc[s] = true;
        work.push_back(s);
      }
  }
  return unc;
}

} // namespace tbank
} // namespace unslop

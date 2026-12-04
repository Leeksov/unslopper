// Offline tests for the T-Bank/CodeLock CFF profile's pure decision logic.
// Build: c++ -std=c++17 -Wall -Wextra -Werror tests/test_tbank_logic.cpp
#include "../src/core/tbank_logic.h"

#include <cstdio>
#include <cstdlib>

using namespace unslop::tbank;

static int failures = 0;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) { std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c); ++failures; } \
  } while (0)

static void test_signed_bst()
{
  // CodeLock 0x10002DB94 GLBOPT1 dispatcher, initial state 0xB303D80E
  // (-1291593714): block 6 `jle state, 0xD8BDE628` is taken, block 14
  // `jg state, 0xB303D80D` is taken, the equality leaf matches.
  const uint64_t s = 0xB303D80E;
  CHECK(compare(Cmp::SLE, s, 0xD8BDE628, 4));
  CHECK(compare(Cmp::SGT, s, 0xB303D80D, 4));
  CHECK(compare(Cmp::EQ, s, 0xB303D80E, 4));
  // The same constants compared unsigned give the opposite answer.
  CHECK(!compare(Cmp::ULE, s, 0x8000000, 4));
  // Width matters: only the low 4 bytes take part in a 4-byte compare.
  CHECK(compare(Cmp::EQ, 0xFFFFFFFFB303D80Eull, s, 4));
  CHECK(!compare(Cmp::EQ, 0xFFFFFFFFB303D80Eull, s, 8));
  CHECK(compare(Cmp::SLT, 0x80, 0x7F, 1));
  CHECK(sign_extend(0x80, 1) == -128);
  CHECK(width_mask(8) == ~uint64_t(0));
}

static void test_opaque_predicate_value()
{
  // v132 = ((0x602C2860 * ((g0 - g1) & 0x553E57A)) & 0x91CD5D80) > 0x2418A872
  // with the read-only __data dwords g0 = 0x779E07EF, g1 = 0x009FD39F.
  uint64_t g0 = 0x779E07EF, g1 = 0x009FD39F;
  uint64_t t = (0x602C2860ull * ((g0 - g1) & width_mask(4) & 0x553E57A)) & width_mask(4);
  bool v132 = compare(Cmp::UGT, t & 0x91CD5D80, 0x2418A872, 4);
  CHECK(v132); // !v132 == 0: the entry CSEL selects 523511597 (0x1F34272D)
}

static void test_read_only_global()
{
  GlobalFacts g;
  g.loaded = true;
  g.segment = "__data";
  g.refs = {{true, false, true, "adrp"}, {true, false, false, "ldr"}};
  CHECK(global_is_read_only(g));
  GlobalFacts w = g;
  w.refs.push_back({true, true, false, "str"});
  CHECK(!global_is_read_only(w));
  GlobalFacts d = g;
  d.refs.push_back({false, false, true, ""}); // pointer stored in data
  CHECK(!global_is_read_only(d));
  GlobalFacts f = g;
  f.fixup = true;
  CHECK(!global_is_read_only(f));
  GlobalFacts u = g;
  u.loaded = false;
  CHECK(!global_is_read_only(u));
  GlobalFacts got = g;
  got.segment = "__got";
  CHECK(!global_is_read_only(got));
  GlobalFacts x = g;
  x.executable = true;
  CHECK(!global_is_read_only(x));
  GlobalFacts m = g;
  m.refs.push_back({true, false, false, "stp"});
  CHECK(!global_is_read_only(m));
}

static void test_escape_models()
{
  // Monotone model: everything ending above the lowest escape is aliased.
  CHECK(!slot_may_alias(0x1000, 8, -1));
  CHECK(slot_may_alias(0x1000, 8, 0xFE0));
  CHECK(!slot_may_alias(0xF00, 8, 0xFE0));
  // Bounded model (0x1000CA818): the Swift access buffer at 0xFE0 escapes
  // into swift_beginAccess; the next referenced slot is the alias pointer
  // at 0x1000, so the state at 0x1008 is not reachable through it.
  std::set<int64_t> b = {0xFE0, 0x1000, 0x1008, 0x1010, 0x1020};
  auto iv = escape_intervals({0xFE0}, b, 0x10A0);
  CHECK(iv.size() == 1 && iv[0].lo == 0xFE0 && iv[0].hi == 0x1000);
  CHECK(slot_in_intervals(0xFF8, 8, iv));
  CHECK(!slot_in_intervals(0x1000, 8, iv));
  CHECK(!slot_in_intervals(0x1008, 4, iv));
  auto top = escape_intervals({0x1020}, b, 0x10A0);
  CHECK(top[0].hi == 0x10A0);
}

static void test_def_coverage()
{
  // 0 -> 1 (def) -> 2 -> 3 -> 2 ; 0 -> 4 -> 3   (4 bypasses the def)
  std::vector<std::vector<int>> succ = {{1, 4}, {2}, {3}, {2}, {3}};
  auto unc = uncovered_at_entry(succ, {1});
  CHECK(unc[0] && unc[1] && unc[4]);
  CHECK(unc[3] && unc[2]); // reachable through 4 without the def
  std::vector<std::vector<int>> succ2 = {{1}, {2}, {3}, {2}};
  auto unc2 = uncovered_at_entry(succ2, {1});
  CHECK(unc2[0] && unc2[1] && !unc2[2] && !unc2[3]);
  // Unreachable blocks are never uncovered.
  std::vector<std::vector<int>> succ3 = {{1}, {}, {1}};
  auto unc3 = uncovered_at_entry(succ3, {});
  CHECK(!unc3[2]);
}

int main()
{
  test_signed_bst();
  test_opaque_predicate_value();
  test_read_only_global();
  test_escape_models();
  test_def_coverage();
  if (failures) { std::fprintf(stderr, "%d failure(s)\n", failures); return 1; }
  std::puts("test_tbank_logic: all passed");
  return 0;
}

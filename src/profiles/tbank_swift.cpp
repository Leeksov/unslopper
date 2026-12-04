// T-Bank / CodeLock Swift CFF profile: signed-BST stack-state dispatcher with
// alias-pointer state stores, CSEL next-state tails and read-only-global
// opaque predicates. Context planner derived from core/stack_jtbl.cpp; see
// docs/tbank_swift_cff.md for the design and the safety argument.
#include "tbank_swift.h"
#include "tbank_logic.h"
#include "frame_alias.h"
#include "block_dup.h"
#include "profile.h"
#include "unslop_log.h"

#include <bytes.hpp>
#include <fixup.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace unslop {
namespace {

using tbank::width_mask;

struct Var
{
  int kind = 0, size = 0; // kind 1 = register, 2 = stack slot
  int64_t off = 0;
  bool operator==(const Var &b) const { return kind == b.kind && size == b.size && off == b.off; }
  bool operator<(const Var &b) const { return std::tie(kind, off, size) < std::tie(b.kind, b.off, b.size); }
};
using Vars = std::set<Var>;

// A known constant. `q` marks constant provenance: derived only from
// literals, proven read-only globals (opaque-predicate material) and
// single-definition stack slots holding such values. Loop-carried values
// (`i = i + 1` reads a multiply-defined variable) never have q set, so
// keeping q facts for branch conditions cannot unroll application loops.
// `addr` facts hold the frame address of the tracked state slot (v = its
// decompiler stack offset); they are never projected out of a context.
struct Fact
{
  uint64_t v = 0;
  bool q = false;    // constant provenance
  bool addr = false;
  bool g = false;    // derived from at least one read-only global
  bool operator==(const Fact &b) const
  {
    return v == b.v && q == b.q && addr == b.addr && g == b.g;
  }
  bool operator<(const Fact &b) const
  {
    return std::tie(v, q, addr, g) < std::tie(b.v, b.q, b.addr, b.g);
  }
};

// Stack slots with exactly one direct definition that nothing else can write
// (planning only). Values read from them keep constant provenance.
thread_local const std::set<std::pair<int64_t, int>> *g_single_def = nullptr;
bool single_def(const Var &v)
{
  return v.kind == 2 && g_single_def != nullptr && g_single_def->count({v.off, v.size});
}

// Whether literal-only values count as constant provenance (planning level).
thread_local bool g_literal_q = true;
// A detached downstream trial is running: the optimizer must not recurse.
thread_local bool g_trial_active = false;

// Stack offset of the state slot whose address is tracked (planning only).
thread_local int64_t g_tracked = INT64_MIN;
bool is_tracked_addr(const mop_t &m)
{
  return g_tracked != INT64_MIN && m.t == mop_a && m.a && m.a->t == mop_S && m.a->s
      && int64_t(m.a->s->off) == g_tracked;
}
using Env = std::map<Var, Fact>;

std::optional<Var> variable(const mop_t &m)
{
  if (m.size < 1 || m.size > 8) return {};
  if (m.t == mop_r) return Var{1, m.size, int64_t(m.r)};
  if (m.t == mop_S && m.s) return Var{2, m.size, int64_t(m.s->off)};
  return {};
}
bool overlaps(const Var &a, const Var &b)
{
  return a.kind == b.kind && a.off < b.off + b.size && b.off < a.off + a.size;
}

bool call_in(const mop_t &m);
bool call_in(const minsn_t &i)
{
  return i.opcode == m_call || i.opcode == m_icall || call_in(i.l) || call_in(i.r) || call_in(i.d);
}
bool call_in(const mop_t &m)
{
  if (m.t == mop_d && m.d) return call_in(*m.d);
  if (m.t == mop_f) return true;
  return false;
}

bool pure(mcode_t op)
{
  switch (op)
  {
  case m_mov: case m_low: case m_high: case m_xdu: case m_xds:
  case m_neg: case m_bnot: case m_lnot:
  case m_add: case m_sub: case m_mul: case m_udiv: case m_sdiv: case m_umod: case m_smod:
  case m_or: case m_and: case m_xor: case m_shl: case m_shr: case m_sar:
    return true;
  default:
    return is_mcode_set(op) && op != m_sets && op != m_seto && op != m_setp;
  }
}

std::optional<tbank::Cmp> cmp_of(mcode_t op)
{
  using tbank::Cmp;
  switch (op)
  {
  case m_setz: case m_jz: return Cmp::EQ;
  case m_setnz: case m_jnz: return Cmp::NE;
  case m_setae: case m_jae: return Cmp::UGE;
  case m_setb: case m_jb: return Cmp::ULT;
  case m_seta: case m_ja: return Cmp::UGT;
  case m_setbe: case m_jbe: return Cmp::ULE;
  case m_setg: case m_jg: return Cmp::SGT;
  case m_setge: case m_jge: return Cmp::SGE;
  case m_setl: case m_jl: return Cmp::SLT;
  case m_setle: case m_jle: return Cmp::SLE;
  default: return {};
  }
}

// ---------------------------------------------------------------------------
// Read-only globals (opaque predicate inputs).
std::string lower(std::string s)
{
  for (auto &c : s) c = char(std::tolower((unsigned char)c));
  return s;
}

// Cleared for every decompilation: bytes and xrefs may change in between,
// and different databases can share an image base.
std::map<std::pair<ea_t, int>, std::optional<uint64_t>> g_ro_cache;

std::optional<uint64_t> ro_global(ea_t ea, int size)
{
  auto &cache = g_ro_cache;
  auto key = std::make_pair(ea, size);
  auto it = cache.find(key);
  if (it != cache.end()) return it->second;
  std::optional<uint64_t> out;
  if (size >= 1 && size <= 8 && ea != BADADDR)
  {
    tbank::GlobalFacts g;
    g.loaded = true;
    for (int i = 0; i < size; ++i)
      if (!is_loaded(ea + i)) g.loaded = false;
    segment_t *s = getseg(ea);
    if (s != nullptr && getseg(ea + size - 1) == s)
    {
      qstring name;
      get_segm_name(&name, s);
      g.segment = name.c_str();
      g.executable = (s->perm & SEGPERM_EXEC) != 0 || s->type == SEG_CODE;
    }
    for (ea_t p = ea >= 7 ? ea - 7 : 0; p < ea + size; ++p)
      if (exists_fixup(p)) g.fixup = true;
    for (ea_t a = ea >= 15 ? ea - 15 : 0; a < ea + size; ++a)
    {
      xrefblk_t xb;
      for (bool ok = xb.first_to(a, XREF_DATA); ok; ok = xb.next_to())
      {
        tbank::GlobalRef r;
        r.from_code = is_code(get_flags(xb.from));
        r.is_write = xb.type == dr_W;
        r.is_offset = xb.type == dr_O;
        if (r.from_code)
        {
          qstring mn;
          print_insn_mnem(&mn, xb.from);
          r.mnem = lower(mn.c_str());
        }
        g.refs.push_back(r);
      }
    }
    if (tbank::global_is_read_only(g))
    {
      uint8_t buf[8] = {0};
      if (get_bytes(buf, size, ea) == size)
      {
        uint64_t v = 0;
        bool be = inf_is_be();
        for (int i = 0; i < size; ++i)
          v |= uint64_t(buf[be ? size - 1 - i : i]) << (8 * i);
        out = v;
      }
    }
  }
  cache[key] = out;
  return out;
}

// ---------------------------------------------------------------------------
// Constant evaluation.
std::optional<Fact> value(const mop_t &, const Env &, int);

std::optional<Fact> masked_value(const mop_t &m, const Env &env, uint64_t wanted)
{
  auto v = variable(m);
  if (!v) return {};
  uint64_t bits = 0, known = 0;
  bool q = true, g = false, sd = single_def(*v);
  for (auto &kv : env)
  {
    if (!overlaps(*v, kv.first)) continue;
    if (kv.second.addr)
    {
      // Pointer facts are only readable as the exact 8-byte variable.
      if (kv.first == *v && wanted == width_mask(v->size)) return kv.second;
      return {};
    }
    int64_t lo = std::max(v->off, kv.first.off);
    int64_t hi = std::min(v->off + v->size, kv.first.off + kv.first.size);
    bool used = false;
    for (int64_t p = lo; p < hi; ++p)
    {
      int shift = int(p - v->off) * 8;
      if (((uint64_t(255) << shift) & wanted) == 0) continue;
      known |= uint64_t(255) << shift;
      bits |= ((kv.second.v >> ((p - kv.first.off) * 8)) & 255) << shift;
      used = true;
    }
    if (used)
    {
      q = q && kv.second.q && (sd || kv.second.g);
      g = g || kv.second.g;
    }
  }
  if ((known & wanted) != wanted) return {};
  return Fact{bits & wanted, q, false, g};
}

std::optional<Fact> evaluate(const minsn_t &i, const Env &env, int depth, int width)
{
  if (depth <= 0) return {};
  if (i.opcode == m_ldx)
  {
    // Load through the tracked state address reads the state slot.
    auto p = value(i.r, env, depth - 1);
    if (!p || !p->addr) return {};
    Var sv{2, width, int64_t(p->v)};
    Env one;
    for (auto &kv : env)
      if (overlaps(sv, kv.first)) one.insert(kv);
    uint64_t bits = 0, known = 0;
    bool q = false; // the state slot has many definitions
    for (auto &kv : one)
    {
      if (kv.second.addr) return {};
      for (int64_t b = std::max(sv.off, kv.first.off);
           b < std::min(sv.off + sv.size, kv.first.off + kv.first.size); ++b)
      {
        int sh = int(b - sv.off) * 8;
        known |= uint64_t(255) << sh;
        bits |= ((kv.second.v >> ((b - kv.first.off) * 8)) & 255) << sh;
      }
    }
    if ((known & width_mask(width)) != width_mask(width)) return {};
    return Fact{bits, q};
  }
  if (!pure(i.opcode)) return {};
  if (i.opcode == m_mov && i.l.size == 8 && width == 8)
  {
    auto a = value(i.l, env, depth - 1);
    if (a && a->addr) return a;
  }
  if (i.opcode == m_and)
  {
    // `x & mask` with only the masked bytes known (partial-width booleans).
    auto b = value(i.r, env, depth - 1);
    if (b && !b->addr)
    {
      auto a = masked_value(i.l, env, b->v);
      if (a) return Fact{a->v & b->v & width_mask(width), a->q && b->q, false, a->g || b->g};
    }
  }
  auto a = value(i.l, env, depth - 1);
  if (!a || a->addr) return {};
  uint64_t r = 0;
  bool q = a->q, g = a->g;
  switch (i.opcode)
  {
  case m_mov: case m_low: case m_xdu: r = a->v; break;
  case m_high:
  {
    int sh = (i.l.size - width) * 8;
    if (sh <= 0 || sh >= 64) return {};
    r = a->v >> sh;
    break;
  }
  case m_xds: r = uint64_t(tbank::sign_extend(a->v, i.l.size)); break;
  case m_neg: r = 0 - a->v; break;
  case m_bnot: r = ~a->v; break;
  case m_lnot: r = (a->v & width_mask(i.l.size)) == 0; break;
  default:
  {
    auto b = value(i.r, env, depth - 1);
    if (!b || b->addr) return {};
    q = q && b->q;
    g = g || b->g;
    int n = i.l.size;
    uint64_t ua = a->v & width_mask(n), ub = b->v & width_mask(n);
    if (auto c = cmp_of(i.opcode))
    {
      r = tbank::compare(*c, a->v, b->v, n) ? 1 : 0;
      break;
    }
    switch (i.opcode)
    {
    case m_add: r = a->v + b->v; break;
    case m_sub: r = a->v - b->v; break;
    case m_mul: r = a->v * b->v; break;
    case m_and: r = a->v & b->v; break;
    case m_or: r = a->v | b->v; break;
    case m_xor: r = a->v ^ b->v; break;
    case m_udiv: if (ub == 0) return {}; r = ua / ub; break;
    case m_umod: if (ub == 0) return {}; r = ua % ub; break;
    case m_sdiv: case m_smod:
    {
      int64_t sa = tbank::sign_extend(a->v, n), sb = tbank::sign_extend(b->v, n);
      if (sb == 0 || (sb == -1 && sa == tbank::sign_extend(uint64_t(1) << (n * 8 - 1), n)))
        return {};
      r = uint64_t(i.opcode == m_sdiv ? sa / sb : sa % sb);
      break;
    }
    case m_shl: if (ub >= uint64_t(width * 8)) return {}; r = a->v << ub; break;
    case m_shr: if (ub >= uint64_t(n * 8)) return {}; r = ua >> ub; break;
    case m_sar:
      if (ub >= uint64_t(n * 8)) return {};
      r = uint64_t(tbank::sign_extend(a->v, n) >> ub);
      break;
    default: return {};
    }
  }
  }
  return Fact{r & width_mask(width), q, false, g};
}

std::optional<Fact> value(const mop_t &m, const Env &env, int depth)
{
  if (depth <= 0 || m.size < 1 || m.size > 8) return {};
  if (m.t == mop_n) return Fact{m.nnn->value & width_mask(m.size), g_literal_q};
  if (is_tracked_addr(m) && m.size == 8) return Fact{uint64_t(g_tracked), false, true};
  if (m.t == mop_v)
  {
    auto g = ro_global(m.g, m.size);
    if (g) return Fact{*g & width_mask(m.size), true, false, true};
    return {};
  }
  if (variable(m)) return masked_value(m, env, width_mask(m.size));
  if (m.t == mop_d && m.d) return evaluate(*m.d, env, depth - 1, m.size);
  return {};
}

// Evaluate a conditional jump tail. nullopt = unknown.
std::optional<bool> branch_taken(const minsn_t &t, const Env &env)
{
  if (call_in(t)) return {};
  if (t.opcode == m_jcnd)
  {
    auto a = value(t.l, env, 32);
    if (!a || a->addr) return {};
    return (a->v & width_mask(t.l.size)) != 0;
  }
  auto c = cmp_of(t.opcode);
  if (!c) return {};
  // Two addresses inside the same frame (e.g. a stack-probe loop bound):
  // their order is the order of their frame offsets.
  if (t.l.t == mop_a && t.r.t == mop_a && t.l.a && t.r.a && t.l.a->t == mop_S
    && t.r.a->t == mop_S && t.l.a->s && t.r.a->s)
  {
    int64_t x = t.l.a->s->off, y = t.r.a->s->off;
    return tbank::compare(*c, uint64_t(x), uint64_t(y), 8);
  }
  auto a = value(t.l, env, 32), b = value(t.r, env, 32);
  if (!a || !b || a->addr || b->addr) return {};
  return tbank::compare(*c, a->v, b->v, t.l.size);
}

void uses(const mop_t &m, Vars &v)
{
  auto x = variable(m);
  if (x) v.insert(*x);
  else if (m.t == mop_d && m.d && pure(m.d->opcode))
  {
    uses(m.d->l, v);
    uses(m.d->r, v);
  }
}

// Uses of the tracked state address: only as the address of stx/ldx, as the
// source of a whole-variable copy, or in a comparison. Anything else (call
// argument, arithmetic, stored as data) lets it escape: abort planning.
bool is_ptr(const mop_t &m, const Env &env)
{
  if (is_tracked_addr(m)) return true;
  if (!variable(m)) return false;
  auto v = variable(m);
  for (auto &kv : env)
    if (kv.second.addr && overlaps(*v, kv.first)) return true;
  return false;
}
bool ptr_free(const mop_t &m, const Env &env);
bool insn_ptr_ok(const minsn_t &i, bool top, const Env &env)
{
  bool cmp = is_mcode_jcond(i.opcode) || is_mcode_set(i.opcode);
  auto sub = [&](const mop_t &m, bool allowed) {
    if (is_ptr(m, env)) return allowed && (m.t == mop_a || m.size == 8);
    return ptr_free(m, env);
  };
  if (i.opcode == m_stx)
    return sub(i.l, false) && sub(i.r, false) && sub(i.d, top);
  if (i.opcode == m_ldx)
    return sub(i.l, false) && sub(i.r, true) && (top || ptr_free(i.d, env));
  if (cmp)
    return sub(i.l, true) && sub(i.r, true);
  bool copy = top && i.opcode == m_mov && variable(i.d) && i.d.size == 8;
  bool dst_ok = top ? (variable(i.d) || i.d.t == mop_b || i.d.t == mop_z || ptr_free(i.d, env))
                    : ptr_free(i.d, env);
  return sub(i.l, copy) && sub(i.r, false) && dst_ok;
}
bool ptr_free(const mop_t &m, const Env &env)
{
  switch (m.t)
  {
  case mop_d: return m.d == nullptr || insn_ptr_ok(*m.d, false, env);
  case mop_f:
    if (m.f)
      for (auto &a : m.f->args)
        if (is_ptr(a, env) || !ptr_free(a, env)) return false;
    return true;
  case mop_p:
    return m.pair == nullptr
        || (!is_ptr(m.pair->lop, env) && !is_ptr(m.pair->hop, env)
            && ptr_free(m.pair->lop, env) && ptr_free(m.pair->hop, env));
  default:
    return !is_ptr(m, env);
  }
}

// What an instruction clobbers beyond its exact destination operand.
struct Kill
{
  mlist_t regs;          // may-defined registers (calls: spoiled set)
  bool aliased_mem = false; // may write any aliasable stack slot
  bool indirect_store = false; // stx: may also write confined targets
  bool everything = false;  // opaque instruction
};

struct Planner
{
  mba_t *mba;
  std::vector<tbank::Interval> escapes;          // bounded escape model
  std::vector<std::pair<int64_t, int>> confined; // clobbered by any stx
  std::set<std::pair<int64_t, int>> opaque_slots;  // stack slots given opaque values
  std::unordered_map<const minsn_t *, Kill> kills;

  bool is_aliased(const Var &v) const
  {
    return v.kind == 2
        && (tbank::slot_in_intervals(v.off, v.size, escapes)
            || v.off + v.size > int64_t(mba->inargoff) - mba->shadow_args);
  }
  bool is_confined(const Var &v) const
  {
    if (v.kind != 2) return false;
    for (auto &c : confined)
      if (v.off < c.first + c.second && c.first < v.off + v.size) return true;
    return false;
  }

  const Kill &kill_of(mblock_t *b, const minsn_t *i)
  {
    auto it = kills.find(i);
    if (it != kills.end()) return it->second;
    Kill k;
    k.everything = i->opcode == m_ext || i->opcode == m_push || i->opcode == m_pop;
    k.regs = b->build_def_list(*i, MAY_ACCESS | FULL_XDSU);
    k.aliased_mem = call_in(*i) || i->opcode == m_stx;
    k.indirect_store = i->opcode == m_stx;
    return kills.emplace(i, k).first->second;
  }

  template <class Map>
  void apply_kill(mblock_t *b, const minsn_t *i, Map &facts)
  {
    const Kill &k = kill_of(b, i);
    for (auto it = facts.begin(); it != facts.end();)
    {
      const Var &v = key_of(*it);
      bool dead = k.everything
               || (v.kind == 1 && k.regs.has_any(mreg_t(v.off), v.size))
               || (k.aliased_mem && is_aliased(v))
               || (k.indirect_store && is_confined(v));
      it = dead ? facts.erase(it) : std::next(it);
    }
  }
  // Env variant: losing a stack-slot fact that holds the tracked state
  // address to a clobber (or a partial overwrite) would let an untracked copy
  // survive, so it counts as an escape. A full redefinition is an ordinary
  // overwrite; registers that are spoiled or partially rewritten are dead.
  void kill_env(mblock_t *b, const minsn_t *i, Env &env, const std::optional<Var> &def)
  {
    Env before;
    for (auto &kv : env)
      if (kv.second.addr) before.insert(kv);
    apply_kill(b, i, env);
    for (auto &kv : before)
    {
      // A spoiled or rewritten register no longer holds the address; only a
      // stack slot that a call or an indirect store *may* have written can
      // still hold it untracked.
      if (env.count(kv.first) || kv.first.kind != 2) continue;
      bool overwritten = def && def->kind == kv.first.kind && def->off <= kv.first.off
                      && kv.first.off + kv.first.size <= def->off + def->size;
      if (!overwritten) { escaped = true; escaped_at = i->ea; }
    }
  }
  static const Var &key_of(const Var &v) { return v; }
  static const Var &key_of(const std::pair<const Var, Fact> &p) { return p.first; }

  static std::optional<Var> defined(const minsn_t &i)
  {
    if (i.opcode == m_stx || is_mcode_jcond(i.opcode) || i.opcode == m_goto
      || i.opcode == m_call || i.opcode == m_icall || i.opcode == m_jtbl
      || i.opcode == m_ijmp)
      return {};
    return variable(i.d);
  }

  Vars transfer_need(mblock_t *b, Vars need)
  {
    for (auto i = b->tail; i; i = i->prev)
    {
      if (i->opcode == m_stx && g_tracked != INT64_MIN)
      {
        Var st{2, 8, g_tracked};
        bool hits = false;
        for (auto &v : need)
          if (overlaps(v, st)) hits = true;
        if (hits) uses(i->l, need); // may be a state store through a copy
      }
      auto d = defined(*i);
      bool demanded = false;
      if (d)
        for (auto it = need.begin(); it != need.end();)
          if (overlaps(*d, *it)) { demanded = true; it = need.erase(it); }
          else ++it;
      apply_kill(b, i, need);
      if (demanded && pure(i->opcode) && !call_in(*i))
      {
        uses(i->l, need);
        uses(i->r, need);
      }
    }
    return need;
  }

  bool escaped = false;
  ea_t escaped_at = BADADDR;

  void run_body(mblock_t *b, Env &env)
  {
    for (auto i = b->head; i; i = i->next)
    {
      if (g_tracked != INT64_MIN && !insn_ptr_ok(*i, true, env))
      {
        escaped = true;
        escaped_at = i->ea;
        return;
      }
      if (i->opcode == m_stx)
      {
        auto p = value(i->d, env, 4);
        if (p && p->addr && i->l.size >= 1 && i->l.size <= 8)
        {
          // Precise write of the state slot through its tracked address.
          Var sv{2, i->l.size, int64_t(p->v)};
          auto val = value(i->l, env, 32);
          kill_env(b, i, env, std::nullopt);
          for (auto it = env.begin(); it != env.end();)
            it = overlaps(sv, it->first) ? env.erase(it) : std::next(it);
          if (val && !val->addr) env[sv] = *val;
          continue;
        }
      }
      auto d = defined(*i);
      std::optional<Fact> result;
      if (d && !call_in(*i)) result = evaluate(*i, env, 32, d->size);
      kill_env(b, i, env, d);
      if (d)
      {
        for (auto it = env.begin(); it != env.end();)
        {
          if (!overlaps(*d, it->first)) { ++it; continue; }
          if (it->second.addr && it->first.kind == 2
            && !(d->off <= it->first.off && it->first.off + it->first.size <= d->off + d->size))
          {
            escaped = true; // a partially overwritten state pointer
            escaped_at = i->ea;
          }
          it = env.erase(it);
        }
        if (result) env[*d] = *result;
        if (result && result->q && d->kind == 2) opaque_slots.insert({d->off, d->size});
      }
    }
  }
};

struct Key
{
  int block;
  Env env;
  bool operator<(const Key &b) const
  {
    if (block != b.block) return block < b.block;
    return env < b.env;
  }
};
struct Node
{
  Key key;
  std::vector<int> succ;
  bool dispatch = false;
  bool folded = false; // non-dispatch conditional proven one-way
  int parent = -1;      // first discovering context (diagnostics only)
};

void goto_only(mblock_t *b, int dst, bool replace_tail)
{
  insert_goto_instruction(b, dst, replace_tail);
  b->type = BLT_1WAY;
  b->flags |= MBL_GOTO;
  b->succset.clear();
  b->succset.push_back(dst);
  b->mark_lists_dirty();
}

bool dispatch_compare(mcode_t op)
{
  switch (op)
  {
  case m_jz: case m_jnz: case m_jg: case m_jge: case m_jl: case m_jle:
  case m_ja: case m_jae: case m_jb: case m_jbe:
    return true;
  default:
    return false;
  }
}

struct Detected
{
  Var carrier;
  std::set<int> blocks;
  std::set<uint64_t> constants;
  bool ok = false;
  const char *why = "no_signed_bst";
};

// Find exactly one stack carrier compared against >=4 constants by clean
// compare blocks, at least one ordered (BST) and one with >=3 predecessors.
Detected find_bst(mba_t *mba)
{
  Detected r;
  struct Group { std::set<int> blocks; std::set<uint64_t> k; bool ordered = false; bool head = false; };
  std::map<Var, Group> groups;
  for (int b = 1; b < mba->qty - 1; ++b)
  {
    mblock_t *blk = mba->get_mblock(b);
    minsn_t *t = blk->tail;
    if (!t || !dispatch_compare(t->opcode) || t->r.t != mop_n || t->d.t != mop_b
      || blk->nsucc() != 2)
      continue;
    auto v = variable(t->l);
    if (!v || v->kind != 2 || (v->size != 4 && v->size != 8) || t->r.size != v->size)
      continue;
    bool clean = true;
    for (auto i = blk->head; i && i != t; i = i->next)
      if (i->opcode != m_nop) clean = false;
    if (!clean) continue;
    Group &g = groups[*v];
    g.blocks.insert(b);
    g.k.insert(t->r.nnn->value & width_mask(v->size));
    if (t->opcode != m_jz && t->opcode != m_jnz) g.ordered = true;
    if (blk->npred() >= 3) g.head = true;
  }
  for (auto &kv : groups)
  {
    const Group &g = kv.second;
    if (!g.ordered || !g.head || g.k.size() < 4) continue;
    if (r.ok) { r.ok = false; r.why = "multiple_bst_carriers"; return r; }
    r.ok = true;
    r.carrier = kv.first;
    r.blocks = g.blocks;
    r.constants = g.k;
  }
  return r;
}

// Functions rewritten at GLBOPT1 in this decompilation -> scaffold slots.
std::map<ea_t, std::vector<std::pair<int64_t, int>>> g_handled;

bool disabled()
{
  qstring ev;
  return qgetenv("UNSLOP_NO_TBANK", &ev) && ev == "1";
}

} // namespace

int unflatten_tbank_cff(mba_t *mba, TbankDiagnostics *diag)
{
  TbankDiagnostics local;
  TbankDiagnostics &D = diag != nullptr ? *diag : local;
  D = TbankDiagnostics{};
  auto reject = [&](const char *why) {
    D.reason = why;
    DLOG(L_INFO, "tbank-cff: %s", why);
    return D.promoted;
  };
  if (disabled()) return reject("disabled");
  if (mba != nullptr && mba->maturity == MMAT_GLBOPT2 && g_handled.count(mba->entry_ea))
  {
    // Hex-Rays has forwarded the promoted accesses by now: drop the dead
    // state variable, alias definitions and scratch-slot stores.
    auto scaffold = g_handled[mba->entry_ea];
    g_handled.erase(mba->entry_ea);
    int n = drop_dead_frame_stores(mba, scaffold);
    D.reason = "glbopt2_cleanup";
    return n;
  }
  if (mba == nullptr || mba->maturity != MMAT_GLBOPT1) return reject("deferred_until_glbopt1");
  g_handled.erase(mba->entry_ea);
  const int original = mba->qty;
  if (original < 6 || original > 2000) return reject("input_block_limit");
  Detected det = find_bst(mba);
  if (!det.ok) return reject(det.why);
  D.cases = int(det.constants.size());
  D.dispatch_blocks = int(det.blocks.size());

  // Promote proven `*alias = v` state stores (and other frame aliases whose
  // definitions already cover their uses) before planning. Pure rewrite of
  // identical memory accesses; never changes control flow.
  FrameAliasReport fa;
  D.promoted += promote_frame_aliases(mba, true, &fa);
  std::vector<std::pair<int64_t, int>> scaffold = fa.promoted_slots;

  dump_mba_to_file(mba, "tbank_input");
  Planner P{mba};
  struct TrackGuard
  {
    explicit TrackGuard(int64_t off) { g_tracked = off; }
    ~TrackGuard() { g_tracked = INT64_MIN; }
  } track_guard(det.carrier.off);
  FrameAliasReport facts = frame_alias_facts(mba, det.carrier.off);
  for (auto &iv : facts.escape_ivls) P.escapes.push_back({iv.first, iv.second});
  P.confined = facts.confined;
  if (P.is_aliased(det.carrier) || P.is_confined(det.carrier))
    return reject("carrier_escapes");
  const Var carrier = det.carrier;
  std::set<std::pair<int64_t, int>> single;
  {
    std::map<std::pair<int64_t, int>, int> exact;
    std::vector<std::pair<int64_t, int64_t>> written; // every direct def range
    for (int b = 0; b < original; ++b)
      for (minsn_t *i = mba->get_mblock(b)->head; i; i = i->next)
      {
        if (i->opcode == m_stx || i->d.t != mop_S || !i->d.s) continue;
        int64_t off = i->d.s->off;
        written.push_back({off, off + i->d.size});
        ++exact[{off, i->d.size}];
      }
    for (auto &kv : exact)
    {
      if (kv.second != 1) continue;
      int64_t lo = kv.first.first, hi = lo + kv.first.second;
      int overlapping = 0;
      for (auto &w : written)
        if (w.first < hi && lo < w.second) ++overlapping;
      Var v{2, kv.first.second, lo};
      if (overlapping == 1 && !P.is_aliased(v) && !P.is_confined(v) && !overlaps(v, carrier))
        single.insert(kv.first);
    }
  }
  g_single_def = &single;
  struct SingleGuard { ~SingleGuard() { g_single_def = nullptr; } } single_guard;
  auto is_dispatch = [&](int b) { return det.blocks.count(b) != 0; };

  auto t0 = std::chrono::steady_clock::now();
  auto ms = [&]() {
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - t0).count();
  };
  // Planning levels: 0 counts literal-only values as constant provenance
  // for branch conditions; 1 keeps only read-only-global-derived values (the
  // narrower model). Each candidate graph must survive a detached run of the
  // Hex-Rays global optimizer before it is applied to the live array.
  const char *last_reason = "not_attempted";
  auto fail = [&](const char *why) {
    last_reason = why;
    DLOG(L_INFO, "tbank-cff: %s (level %d)", why, int(g_literal_q ? 0 : 1));
    return -1;
  };
  auto attempt = [&]() -> int {
  P.escaped = false;
  P.opaque_slots.clear();
  // Demand: needC = scalars feeding the next dispatcher (any fact kept),
  // needQ = scalars feeding other conditionals (only opaque facts kept).
  std::vector<Vars> needC(original), needQ(original);
  for (int b : det.blocks) needC[b].insert(carrier);
  bool changed = true;
  for (int iter = 0; changed && iter < original * 2; ++iter)
  {
    changed = false;
    for (int b = original - 2; b > 0; --b)
    {
      mblock_t *blk = mba->get_mblock(b);
      Vars nc, nq;
      for (int j = 0; j < blk->nsucc(); ++j)
      {
        int s = blk->succ(j);
        if (s < 0 || s >= original) return fail("invalid_successor");
        nc.insert(needC[s].begin(), needC[s].end());
        nq.insert(needQ[s].begin(), needQ[s].end());
      }
      if (is_dispatch(b))
      {
        // Clean compare blocks define nothing: demand flows through them
        // (a next-state constant may be computed before the dispatcher and
        // consumed by a CSEL tail after it).
        nc.insert(carrier);
        if (nc != needC[b]) { needC[b] = nc; changed = true; }
        if (nq != needQ[b]) { needQ[b] = nq; changed = true; }
        continue;
      }
      if (blk->nsucc() == 2 && blk->tail && is_mcode_jcond(blk->tail->opcode))
      {
        uses(blk->tail->l, nq);
        uses(blk->tail->r, nq);
      }
      nc = P.transfer_need(blk, nc);
      nq = P.transfer_need(blk, nq);
      if (nc != needC[b]) { needC[b] = nc; changed = true; }
      if (nq != needQ[b]) { needQ[b] = nq; changed = true; }
    }
  }
  if (changed) return fail("demand_did_not_converge");
  DLOG(L_DEBUG, "tbank-cff: timing demand %lldms", ms());

  std::vector<Node> nodes;
  std::map<Key, int> seen;
  int active = -1;
  auto intern = [&](int block, const Env &env) {
    if (block == original - 1) return -1;
    Key key{block, {}};
    for (auto &kv : env)
    {
      bool keep = kv.second.addr; // pointer facts are always part of the key
      for (auto &v : needC[block])
        if (overlaps(v, kv.first)) keep = true;
      // A condition-demand fact matters only if it can be read back with
      // constant provenance (single-definition slot, or global-derived).
      if (!keep && kv.second.q && (kv.second.g || single_def(kv.first)))
        for (auto &v : needQ[block])
          if (overlaps(v, kv.first)) keep = true;
      if (keep) key.env.insert(kv);
    }
    auto old = seen.find(key);
    if (old != seen.end()) return old->second;
    int id = int(nodes.size());
    seen.emplace(key, id);
    Node n;
    n.key = key;
    n.parent = active;
    n.dispatch = is_dispatch(block);
    nodes.push_back(n);
    return id;
  };
  if (mba->get_mblock(0)->nsucc() != 1 || mba->get_mblock(0)->succ(0) != 1)
    return fail("unsupported_entry");
  intern(1, {});
  int dispatches = 0, folded = 0;
  for (size_t i = 0; i < nodes.size(); ++i)
  {
    if (nodes.size() > 4096 || nodes.size() > size_t(original) * 16)
      return fail("context_budget");
    int b = nodes[i].key.block;
    active = int(i);
    mblock_t *blk = mba->get_mblock(b);
    Env env = nodes[i].key.env;
    P.run_body(blk, env);
    if (P.escaped)
    {
      DLOG(L_INFO, "tbank-cff: state address escapes at %a", P.escaped_at);
      return fail("state_address_escapes");
    }
    std::vector<int> succ;
    if (nodes[i].dispatch)
    {
      auto taken = branch_taken(*blk->tail, env);
      if (!taken)
      {
        DLOG(L_INFO, "tbank-cff: unresolved selector in context %d (block %d)", int(i), b);
        if (log_enabled(L_DEBUG))
          for (int c = int(i), n = 0; c >= 0 && n < 24; c = nodes[c].parent, ++n)
            DLOG(L_DEBUG, "  via context %d block %d (%a) facts=%d", c, nodes[c].key.block,
                 mba->get_mblock(nodes[c].key.block)->start, int(nodes[c].key.env.size()));
        return fail("unknown_selector");
      }
      succ.push_back(intern(*taken ? blk->tail->d.b : b + 1, env));
      ++dispatches;
    }
    else if (blk->nsucc() == 2)
    {
      minsn_t *t = blk->tail;
      if (!t || !is_mcode_jcond(t->opcode) || t->d.t != mop_b)
        return fail("unsupported_conditional_exit");
      auto taken = branch_taken(*t, env);
      if (taken)
      {
        succ.push_back(intern(*taken ? t->d.b : b + 1, env));
        nodes[i].folded = true;
        ++folded;
      }
      else
      {
        succ.push_back(intern(t->d.b, env));
        succ.push_back(intern(b + 1, env));
      }
    }
    else if (blk->nsucc() == 1)
    {
      if (blk->tail && (blk->tail->opcode == m_ijmp || blk->tail->opcode == m_jtbl))
        return fail("unresolved_indirect_exit");
      succ.push_back(intern(blk->succ(0), env));
    }
    else if (blk->nsucc() != 0)
      return fail("unsupported_successor_count");
    nodes[i].succ = succ;
  }
  if (dispatches < 2) return fail("insufficient_dispatch_contexts");
  D.contexts = int(nodes.size());
  D.folded = folded;
  DLOG(L_INFO, "tbank-cff: %d dispatch contexts, %d folded conditionals; %d blocks -> %d contexts",
       dispatches, folded, original, int(nodes.size()));

  auto emit = [&](mba_t *m) {
    auto exit = m->get_mblock(original - 1);
    std::vector<mblock_t *> clones, bridges;
    // CPBLK_MINREF recomputes the stack-reference bounds of the array; doing
    // it for every copy is quadratic. Copy fast and recompute on the last.
    for (size_t k = 0; k < nodes.size(); ++k)
    {
      auto &n = nodes[k];
      int flags = k + 1 == nodes.size() ? CPBLK_MINREF : CPBLK_FAST;
      auto c = m->copy_block(m->get_mblock(n.key.block), m->qty - 1, flags);
      clones.push_back(c);
      mblock_t *bridge = nullptr;
      if (n.succ.size() == 2)
      {
        bridge = m->copy_block(c, m->qty - 1, CPBLK_FAST);
        for (auto j = bridge->head; j; j = j->next) bridge->make_nop(j);
      }
      bridges.push_back(bridge);
    }
    auto serial = [&](int id) { return id < 0 ? exit->serial : clones[id]->serial; };
    for (size_t i = 0; i < nodes.size(); ++i)
    {
      auto c = clones[i];
      auto &n = nodes[i];
      c->predset.clear();
      c->succset.clear();
      if (n.succ.size() == 2)
      {
        c->tail->d.make_blkref(serial(n.succ[0]));
        c->succset.push_back(bridges[i]->serial);
        c->succset.push_back(serial(n.succ[0]));
        goto_only(bridges[i], serial(n.succ[1]), false);
      }
      else if (n.succ.size() == 1)
      {
        bool replace = c->tail
          && (c->tail->opcode == m_jtbl || c->tail->opcode == m_goto || n.dispatch || n.folded);
        goto_only(c, serial(n.succ[0]), replace);
      }
      c->mark_lists_dirty();
    }
    auto entry = m->get_mblock(1);
    for (auto i = entry->head; i; i = i->next) entry->make_nop(i);
    goto_only(entry, clones[0]->serial, false);
    for (int i = 0; i < m->qty; ++i) m->get_mblock(i)->predset.clear();
    for (int i = 0; i < m->qty; ++i)
    {
      auto b = m->get_mblock(i);
      for (int j = 0; j < b->nsucc(); ++j)
      {
        auto s = m->get_mblock(b->succ(j));
        if (!s->predset.has(i)) s->predset.push_back(i);
      }
    }
    m->mark_chains_dirty();
    m->verify(true);
  };
  DLOG(L_DEBUG, "tbank-cff: timing plan %lldms", ms());
  try
  {
    bytevec_t serialized;
    mba->serialize(&serialized);
    std::unique_ptr<mba_t> trial(mba_t::deserialize(serialized.begin(), serialized.size()));
    if (!trial) return fail("trial_deserialization_failed");
    emit(trial.get());
    DLOG(L_DEBUG, "tbank-cff: timing trial-emit %lldms", ms());
    FrameAliasReport tfa;
    promote_frame_aliases(trial.get(), true, &tfa);
    trial->verify(true);
    // Hex-Rays can still raise INTERR 50342 later in global optimization on
    // a graph that passes verify(); run it on the detached copy first.
    g_trial_active = true;
    merror_t later = trial->optimize_global();
    g_trial_active = false;
    if (later != MERR_OK || trial->maturity < MMAT_GLBOPT2)
      return fail("trial_downstream_optimizer_rejected");
    trial->verify(true);
    DLOG(L_DEBUG, "tbank-cff: timing trial-opt %lldms", ms());
  }
  catch (...)
  {
    g_trial_active = false;
    return fail("trial_verifier_rejected");
  }
  emit(mba);
  // Definitions inside the entry state (e.g. the MBA scratch pointer) now
  // dominate their uses; promote them as well so Hex-Rays can forward.
  D.promoted += promote_frame_aliases(mba, true, &fa);
  scaffold.insert(scaffold.end(), fa.promoted_slots.begin(), fa.promoted_slots.end());
  scaffold.push_back({carrier.off, carrier.size});
  scaffold.insert(scaffold.end(), P.opaque_slots.begin(), P.opaque_slots.end());
  D.dispatches = dispatches;
  D.reason = "complete";
  g_handled[mba->entry_ea] = scaffold;
  dump_mba_to_file(mba, "tbank_emitted");
  DLOG(L_DEBUG, "tbank-cff: timing live %lldms", ms());
  return dispatches;
  };
  struct LiteralGuard { ~LiteralGuard() { g_literal_q = true; } } literal_guard;
  for (int level = 0; level < 2; ++level)
  {
    g_literal_q = level == 0;
    int r = attempt();
    if (r > 0) return r + D.promoted;
    // Planning failures that do not depend on the level end the search.
    std::string why = last_reason;
    if (why != "trial_downstream_optimizer_rejected" && why != "trial_verifier_rejected"
      && why != "context_budget")
      break;
  }
  return reject(last_reason);
}

// ---------------------------------------------------------------------------
// Profile registration (self-contained: run directly from the pipeline).
namespace {
class TbankSwiftProfile : public Profile
{
public:
  const char *name() const override { return "T-Bank Swift CFF"; }
  ProfileKind kind() const override { return ProfileKind::TBANK_SWIFT; }
  bool self_contained() const override { return true; }
  bool detect(mba_t *mba, const std::map<mreg_t, uint64_t> &) override
  {
    return !disabled() && mba != nullptr && find_bst(mba).ok;
  }
  bool configure(mba_t *, DispatcherInfo *, const std::map<mreg_t, uint64_t> &) override
  {
    return false; // handled by unflatten_tbank_cff, not the generic rewriter
  }
};
} // namespace

Profile *make_tbank_swift() { return new TbankSwiftProfile(); }

void tbank_begin_decompilation(ea_t ea)
{
  g_handled.erase(ea);
  g_ro_cache.clear();
}

bool tbank_trial_active() { return g_trial_active; }

} // namespace unslop

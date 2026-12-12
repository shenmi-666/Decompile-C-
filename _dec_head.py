#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dec11: 高质量 C# 反编译
修复点：
 1. 不再生成 `= null` 占位（虚拟调用直接省略赋值）
 2. 支持 if/else 菱形结构
 3. 调用参数用真实寄存器值
 4. 统一 4 空格缩进
 5. 真实签名（meta.bin MethodDef + Parameter）
 6. 真实静态调用名（addr2name.pkl 99% 覆盖）
"""
import os, re, sys, bisect, pickle, mmap, struct

P = "/storage/emulated/0/Download/page_watch/"
sys.path.insert(0, P)
GEN = P + "cs11/"
os.makedirs(GEN, exist_ok=True)
import cs64

# ---------- meta.bin 签名 ----------
MB = open(P + "meta.bin", "rb").read()
M_STR = 0x4A73AC
M_MET = 0x1C60518
M_METN = 475023
M_PAR = 0x35af6ec

def bname(ni, mx=300):
    if not (0 <= ni < 70000000): return None
    so = M_STR + ni
    if so >= len(MB): return None
    e = MB.find(b"\x00", so, so + mx)
    if e <= so: return None
    try: return MB[so:e].decode("utf-8")
    except: return None

SIG = {}
for i in range(M_METN):
    o = M_MET + i * 36
    ni = struct.unpack_from("<i", MB, o)[0]
    ps = struct.unpack_from("<i", MB, o + 0x10)[0]
    pc = struct.unpack_from("<H", MB, o + 0x22)[0]
    nm = bname(ni)
    if not nm: continue
    pn = []
    pt = []
    if 0 < pc < 24 and ps >= 0:
        for k in range(pc):
            po = M_PAR + (ps + k) * 12
            if po + 12 > len(MB): break
            ni2 = struct.unpack_from("<i", MB, po)[0]
            ti2 = struct.unpack_from("<i", MB, po + 4)[0]
            x = bname(ni2)
            pn.append(x if x else "p%d" % k)
            pt.append(ti2)
    SIG.setdefault(nm, []).append((pc, pn, pt))

# ---------- 数据源 ----------
G = pickle.load(open(P + "groups_final.pkl", "rb"))
GR = G["groups"]
A2N = {}
if os.path.exists(P + "addr2name.pkl"):
    A2N = pickle.load(open(P + "addr2name.pkl", "rb"))
    A2N = {k: v for k, v in A2N.items() if isinstance(k, int) and k > 0x1000}
CODEADDR = sorted(A2N)

# ---------- 真实签名（DiffableCs 声明） ----------
RS = {}
RS2 = {}
if os.path.exists(P + "retsig.pkl"):
    raw = pickle.load(open(P + "retsig.pkl", "rb"))
    for cls, nm, pc, ret, pt in raw:
        RS.setdefault((cls, nm), []).append((pc, ret, pt))
        # 类短名索引（签名里的 cls 是 TypeDef 短名）
        RS2.setdefault((str(cls).split(".")[-1], nm), []).append((pc, ret, pt))
    for k in RS:
        RS[k].sort(key=lambda x: x[0])
    for k in RS2:
        RS2[k].sort(key=lambda x: x[0])

# ---------- 真实字段表（DiffableCs //Field offset） ----------
FD = {}
if os.path.exists(P + "fields_dc.pkl"):
    FD = pickle.load(open(P + "fields_dc.pkl", "rb"))

# ---------- metadata 字段名表（0x58 精确定位） ----------
FEX = {}
if os.path.exists(P + "fields_exact.pkl"):
    FEX = pickle.load(open(P + "fields_exact.pkl", "rb"))

def find_exact(decl):
    if decl in FEX: return FEX[decl]
    return {}

# ---------- 运行时 FieldInfo（klass parent 分组，最可信） ----------
CFR = {}
if os.path.exists(P + "cls_fields_runtime.pkl"):
    CFR = pickle.load(open(P + "cls_fields_runtime.pkl", "rb"))

# 名字唯一性：同名不同类型（Enumerator 撞 37 个）时整表不可信
_CFR_UNIQ = set()
_CMI_UNIQ = set()

def _build_uniq():
    """只保留「短名在 TypeDef 里唯一」的类名，跨类同名一律丢弃"""
    try:
        import collections as _c
        _seen = _c.Counter()
        for _k in list(CFR) + list(CMI):
            _s = str(_k).split(".")[-1]
            _seen[_s] += 1
        for _k in CFR:
            if _seen[str(_k).split(".")[-1]] == 1:
                _CFR_UNIQ.add(_k)
        for _k in CMI:
            if _seen[str(_k).split(".")[-1]] == 1:
                _CMI_UNIQ.add(_k)
    except Exception:
        pass

def _cfr_unique(cn):
    if not _CFR_UNIQ: _build_uniq()
    return cn in _CFR_UNIQ

def _cmr_unique(cn):
    if not _CFR_UNIQ: _build_uniq()
    return cn in _CMI_UNIQ

# FEX（metadata 精确字段名表）同样要做唯一性过滤
_FEX_UNIQ = set()
_FEX_READY = [False]

def _build_fex_uniq():
    if _FEX_READY[0]: return
    _FEX_READY[0] = True
    try:
        import collections as _c
        _seen = _c.Counter()
        # FEX 的键是 TypeDef 名；用 CMETA 的行数做粗略重复判定不靠谱，
        # 直接用 FEX 键里去元数后的短名冲突判定
        for _k in FEX:
            _seen[str(_k).split(".")[-1]] += 1
        for _k in FEX:
            if _seen[str(_k).split(".")[-1]] == 1:
                _FEX_UNIQ.add(_k)
    except Exception:
        pass

# ---------- 运行时 vtable 槽位 -> 方法名 ----------
VSLOT = {}
if os.path.exists(P + "vslot.pkl"):
    VSLOT = pickle.load(open(P + "vslot.pkl", "rb"))

# ---------- 泛型类字段（mi+0x20 声明类反查） ----------
CMI = {}
if os.path.exists(P + "cls_fields_by_mi.pkl"):
    CMI = pickle.load(open(P + "cls_fields_by_mi.pkl", "rb"))

# ---------- 运行时 FieldInfo：(klass地址) -> {off: (name, type)} ----------
FTYP = {}
if os.path.exists(P + "fi_merged.pkl"):
    FTYP = pickle.load(open(P + "fi_merged.pkl", "rb"))
elif os.path.exists(P + "fi_typed2.pkl"):
    FTYP = pickle.load(open(P + "fi_typed2.pkl", "rb"))

# TypeDef 索引 -> 类名表（供参数类型解析）
try:
    _TK = pickle.load(open(P + "types_ok.pkl", "rb"))
    TOKLIST = [t["name"] for t in _TK]
except Exception:
    TOKLIST = []

# 表达式 -> 类型名（链式解析用）
TYPE_OF = {}

# 全局唯一偏移归属：只在「本类查不到」时兜底（静态类字段）
_GLOBAL_BY_OFF = {}

# sid 名 -> klass：OSA_T1__T2_ 这种文件名规范名映射到真实 klass（延迟构建）
_SID2K = {}
_SID2K_READY = [False]

def _build_sid2k():
    if _SID2K_READY[0]: return _SID2K
    _SID2K_READY[0] = True
    _raw = {}
    def put(nm, k):
        _raw.setdefault(nm, set()).add(k)
    if os.path.exists(P + "n2k_rt.pkl"):
        for _nm, _k in pickle.load(open(P + "n2k_rt.pkl", "rb")).items():
            put(sid(_nm), _k)
            put(_gk(_nm), _k)
    if os.path.exists(P + "grp2klass.pkl"):
        for _gk2, _k in pickle.load(open(P + "grp2klass.pkl", "rb")).items():
            if not isinstance(_gk2, tuple) or len(_gk2) < 3: continue
            _b = _gk2[1] + ("`%d" % _gk2[2] if _gk2[2] else "")
            put(sid(_b), _k)
            put(_gk(_b), _k)
    # 只有「一个名字唯一对应一个 klass」才可信；冲突名丢弃，避免跨类串字段
    for _nm, _ks in _raw.items():
        if len(_ks) == 1:
            _SID2K[_nm] = next(iter(_ks))
    return _SID2K

def _gk(name):
    """OSA`2 / OSA<T1, T2> / OSA_T1__T2_ 一律归一到 (基名, 元数)"""
    if not name: return ""
    tail = name.split("<")[0].split("`")[0].split(".")[-1]
    argc = 0
    if "`" in name:
        try: argc = int(name.split("`")[1].split(".")[0])
        except Exception: argc = 0
    elif "<" in name:
        inner = name[name.index("<") + 1:name.rindex(">")]
        argc = inner.count(",") + 1
    else:
        # sid 后的形式：Dictionary_T1__T2_ -> argc=2, base=Dictionary
        ts = re.findall(r"_T(\d+)", tail)
        if ts:
            argc = len(ts)
            tail = tail[:tail.index("_T")]
    return "%s_N%d" % (sid(tail), argc)

def TD_NAME_BY_RID(rid):
    try:
        i = int(rid)
    except Exception:
        return None
    if 0 <= i < len(TOKLIST):
        return TOKLIST[i]
    return None

# Unity 引擎对象固定低偏移布局（仅保留运行时 FieldInfo 实测存在的名字）
UNITY_LAYOUT = {
    0x00: "m_CachedPtr",
    0x10: "m_CachedPtr",
}

def mk_reserved(off):
    """未知偏移的合法占位名；负偏移用 n 前缀，保证是合法标识符"""
    try:
        o = int(off)
    except Exception:
        return "m_SlotUnknown"
    if o < 0:
        return "m_SlotN%03X" % (-o)
    return "m_Slot%03X" % o

# ---------- 声明序对齐：把未知偏移按 metadata 声明序套上真名 ----------
SLOTMAP = {}

def _decl_order(decl):
    """metadata 里该类的字段声明序（按 fieldStart 内的序号）"""
    if not decl: return []
    for v in _tname_variants(decl):
        e = CMETA.get(v)
        if e:
            return [n for n, iv in sorted(e.items(), key=lambda x: x[1][0])
                    if norm_field_name(n)]
    return []

def _this_offsets(g):
    """该组方法里对 this 的常量偏移集合（严格：只认方法开头的 mov xN, x0）"""
    import collections as _c
    cnt = _c.Counter()
    for mk, mv in g.get("methods", {}).items():
        c = mv.get("code")
        if not c: continue
        try: ins = disasm(c, msize(c))
        except Exception: continue
        thisr = None
        for (a, mn, op) in ins:
            o = [x.strip() for x in op.split(",")] if op else []
            if mn == "mov" and len(o) >= 2:
                # x0 被改写：this 失效
                if o[0].strip() in ("x0", "w0"):
                    thisr = None
                    continue
                # mov xN, x0 -> xN 是 this
                if thisr is None and o[1].strip() == "x0":
                    m2 = re.fullmatch(r"[xX](\d{1,2})", o[0].strip())
                    if m2: thisr = "x" + m2.group(1)
                continue
            if not (mn.startswith("ld") or mn.startswith("st")): continue
            if len(o) < 2: continue
            for rr in (("x0", "w0") if thisr is None else (thisr,)):
                m3 = re.search(r"\[\s*" + rr + r"\s*,\s*#(0x[0-9a-fA-F]+|\d+)\]", op)
                if m3:
                    try: cnt[int(m3.group(1), 0)] += 1
                    except Exception: pass
                    break
    return cnt

def build_slotmap(gkey, g):
    """已停用：按「声明序对齐」猜偏移会造出 TACTICS_ITEM_PACK_END_DRAG 这类假名。
    宁可显示诚实的 m_SlotXXX，也不输出编造字段名。"""
    return {}

# ---------- metadata 字段声明表（覆盖未加载的泛型类） ----------
CMETA = {}
if os.path.exists(P + "cls_meta_fields.pkl"):
    CMETA = pickle.load(open(P + "cls_meta_fields.pkl", "rb"))

# 类名 -> klass 地址（用于链式类型解析）
CLS2K = {}
if os.path.exists(P + "n2k_rt.pkl"):
    CLS2K = pickle.load(open(P + "n2k_rt.pkl", "rb"))
if not CLS2K and os.path.exists(P + "kva2name.pkl"):
    _k2n = pickle.load(open(P + "kva2name.pkl", "rb"))
    _DELTA = 0x75b76c6000 - 0x70a64a5940
    for _k, _n in _k2n.items():
        CLS2K.setdefault(_n, _k - _DELTA)

# ---------- 类 -> 真实 klass 地址（按方法代码反查，最可靠） ----------
GRP2K = {}
if os.path.exists(P + "grp2klass.pkl"):
    GRP2K = pickle.load(open(P + "grp2klass.pkl", "rb"))

def tfields(typename):
    """按类型名查字段表"""
    if not typename: return {}
    # 先查「文件名规范名 -> 真实 klass」映射（OSA_T1__T2_ -> OSA`2）
    k = _build_sid2k().get(typename)
    if k and k in FTYP and FTYP[k]: return FTYP[k]
    for cand in _tname_variants(typename):
        k = CLS2K.get(cand)
        if k and k in FTYP and FTYP[k]: return FTYP[k]
    for cand in _tname_variants(typename):
        if cand in CMETA and CMETA[cand]:
            return {i * 8: (nm, None) for nm, i in
                    ((n, v[0]) for n, v in CMETA[cand].items())}
    # 泛型实例：List<CellViewsHolder> / Dictionary<K,V> 等
    # 字段布局与开放泛型相同，退回开放泛型的字段表
    if "<" in typename:
        openg = typename.split("<")[0]
        for cand in (openg + "`1", openg + "`2", openg + "`3", openg):
            k = CLS2K.get(cand)
            if k and k in FTYP and FTYP[k]: return FTYP[k]
            if cand in CMETA and CMETA[cand]:
                return {i * 8: (nm, None) for nm, i in
                        ((n, v[0]) for n, v in CMETA[cand].items())}
    return {}

def fields_of_group(key):
    """按 groups key 直接取该类的真实字段表（最高可信）"""
    k = GRP2K.get(key)
    if k and k in FTYP: return FTYP[k]
    return {}

def _tname_variants(n):
    """生成类名变体：<T1, T2> -> `2 等"""
    out = [n]
    if "<" in n:
        base = n.split("<")[0]
        if ">" not in n: return [n, base]
        inner = n[n.index("<") + 1:n.rindex(">")]
        argc = inner.count(",") + 1
        out.append("%s`%d" % (base, argc))
        out.append(base)
    return out

def ldr_chain(base_expr, off):
    """链式字段访问：沿类型递归解析，返回 C# 成员表达式或 None"""
    if base_expr is None: return None
    if "\x00" in base_expr:
        # \x00KLASS:obj\x00 -> 取 obj 本身
        if base_expr.startswith("\x00KLASS:"):
            base_expr = base_expr[7:-1]
        else:
            return None
    if base_expr in ("0", "null"): return None
    if base_expr == "this": return None
    # 从 base_expr 的类型推断
    tp = TYPE_OF.get(base_expr)
    if not tp: return None
    fl = tfields(tp)
    if off in fl:
        nm, tn = fl[off]
        n2 = norm_field_name(nm)
        if n2:
            full = "%s.%s" % (base_expr, sid(n2))
            if tn: TYPE_OF[full] = tn
            else:
                TYPE_OF[full] = _guess_container(n2)
            return full
    return None

def norm_field_name(nm):
    """规范化字段名：<Xxx>k__BackingField -> Xxx"""
    if not nm: return None
    m = re.fullmatch(r"<([A-Za-z_][A-Za-z0-9_]*)>k__BackingField", nm)
    if m: return m.group(1)
    if nm.startswith("<"): return None
    return nm

def _guess_container(fname):
    """按字段名推断容器类型（类型指针缺失时的兜底）"""
    if not fname: return None
    low = fname.lower()
    if low in ("_items", "items", "m_items", "_array", "array"):
        return "object[]"
    if "list" in low or low.endswith("items"):
        return "List`1"
    if "dict" in low or "map" in low:
        return "Dictionary`2"
    if "array" in low or low.endswith("arr"):
        return "object[]"
    return None

def _field_type_by_name(decl, fname, offs=None):
    """字段名 -> 嵌套类型名（_Params -> BaseParams），用偏移覆盖率挑"""
    if not fname or not decl: return None
    base = decl.split("<")[0]
    cand = fname.lstrip("_m")
    if not cand: return None
    cand = cand[0].upper() + cand[1:]
    pool = []
    for t in (cand, base + "." + cand, base + "/" + cand, cand + "`1",
              base + "." + cand + "`1", base + "/" + cand + "`1"):
        if (t in CMETA or t in CLS2K) and t not in pool:
            pool.append(t)
    for n in list(CMETA) + list(CLS2K):
        tail = n.split(".")[-1].split("/")[-1]
        if tail.endswith(cand) and n not in pool:
            pool.append(n)
    if not pool:
        return None

    def _fields(x):
        if x in CMETA:
            return {i * 8 for _nm, i in ((a, b[0]) for a, b in CMETA[x].items())}
        k = CLS2K.get(x)
        return set(FTYP.get(k, {}).keys()) if k else set()

    def _n(x):
        return len(_fields(x))

    def _score(x):
        tail = x.split(".")[-1].split("/")[-1]
        exact = 1 if tail == cand else 0
        # 偏移覆盖率：最硬证据
        cover = 0
        if offs:
            fl = _fields(x)
            if fl:
                cover = len(set(offs) & fl)
        return (cover, exact, -abs(_n(x) - 25))
    return max(pool, key=_score)

# ---------- 偏移 -> 常见字段名（链式解析失败时兜底，杜绝 _vNN） ----------
OFFNAME = {}
def _build_offname():
    """统计每个偏移上出现频率最高的字段名"""
    import collections
    cnt = collections.defaultdict(collections.Counter)
    for k, flds in FTYP.items():
        for off, (nm, tn) in flds.items():
            if nm and not nm.startswith("<") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", nm):
                cnt[off][nm] += 1
    for off, c in cnt.items():
        OFFNAME[off] = c.most_common(1)[0][0]

def offfname(off):
    """偏移 -> 合法字段名占位（只用结构化语义，绝不借用其他类的字段名）"""
    SEM = {0x10: "items", 0x18: "size", 0x1c: "version",
           0x20: "syncRoot", 0x28: "count", 0x30: "freeCount",
           0x34: "version2", 0x38: "comparer", 0x40: "keys",
           0x48: "values", 0x50: "capacity", 0x58: "length",
           0x60: "buffer", 0x68: "m_buckets", 0x70: "m_entries"}
    if off in SEM: return SEM[off]
    return "reserved_%03x" % off

def _semantic_type(off, base):
    """按偏移推断可能的类型（供后续链式访问用）"""
    SEM = {0x10: "object[]", 0x18: "int", 0x1c: "int", 0x28: "int",
           0x30: "int", 0x34: "int"}
    return SEM.get(off)

def find_slot(decl, cname, off):
    """按类名族查 vtable 槽位名"""
    for cn in cand_names(decl, cname):
        if cn in VSLOT:
            nm = VSLOT[cn].get(off)
            if nm: return nm
    return None

def gen_name(decl):
    """Singleton<T> -> Singleton`1 ; OneOrMore<T1,T2> -> OneOrMore`2"""
    m = re.match(r"^([^<]+)<(.+)>$", decl or "")
    if not m: return decl
    base, args = m.group(1), m.group(2)
    n = 0
    depth = 0
    for c in args:
        if c == "<": depth += 1
        elif c == ">": depth -= 1
        elif c == "," and depth == 0: n += 1
    return "%s`%d" % (base, n + 1)

def cand_names(decl, cname):
    """精确候选：decl 本身 + 泛型名转换 + 类名 + 运行时表键变体"""
    out = []
    if decl:
        out.append(decl)
        g = gen_name(decl)
        if g and g not in out: out.append(g)
    if cname and cname not in out: out.append(cname)
    # 只有确实带元数（`N 或 <...>）时才补「去元数」变体；
    # 否则 Enumerator / Entry 这类通用名会串到别的类
    more = []
    for x in list(out):
        if not re.search(r"`\d+$", x) and "<" not in x: continue
        b = re.sub(r"`\d+$", "", x).split("<")[0]
        if b and b not in out and b not in more: more.append(b)
    return out + more

def find_fields(clsnames):
    """严格匹配：运行时 FieldInfo 优先，其次 DiffableCs"""
    for cn in clsnames:
        if cn and cn in CFR:
            return {v: (k, "object") for k, v in CFR[cn].items()}
    for cn in clsnames:
        if cn and cn in FD:
            return FD[cn]
    return {}

def find_meta_fields(clsnames):
    """FEX 的键是带 <...> 的声明名；不带泛型参数的名字一律不接受（会串类）"""
    if not _FEX_READY[0]: _build_fex_uniq()
    for cn in clsnames:
        if not cn or "<" not in cn: continue
        if cn in _FEX_UNIQ:
            return FEX[cn]
    return {}

# 类 -> 父类名（用 CFR 键族 + base 推导）
PARENT = {}
def _find_parent(decl, base, cname):
    """从 base 推出 CFR 中的父类键；必须与当前类不同族"""
    if not base: return None
    cur_base = (decl or "").split("<")[0]
    n_cur = 1
    m = re.match(r"^(.*)<(.+)>$", decl or "")
    if m:
        depth = 0
        for c in m.group(2):
            if c == "<": depth += 1
            elif c == ">": depth -= 1
            elif c == "," and depth == 0: n_cur += 1
    cands = []
    if base in CFR: cands.append(base)
    for n in (n_cur, 1, 2, 3, 4):
        cands.append("%s`%d" % (base, n))
    for k in cands:
        if k in CFR and k.split("`")[0] != cur_base:
            return k
    return None

for _k, _g in GR.items():
    _d = _g.get("decl") or ""
    _b = _g.get("base") or ""
    if not _d or not _b: continue
    cur_base = _d.split("<")[0]
    if _b == cur_base:
        # base 就是自己去掉泛型 -> 需要沿 CFR 家族向上找真正父类
        continue
    p = _find_parent(_d, _b, cur_base)
    if p and p != _d:
        PARENT[_d] = p

# 手工补关键继承链（CFR 已知）
_EXTRA = {
    "L12NewScrollRectAdapter`1": "L12ScrollRectAdapter`2",
    "L12ScrollRectMultiPrefabAdapter`2": "L12ScrollRectAdapter`2",
    "L12ScrollRectGridAdapter`2": "L12ScrollRectAdapter`2",
    "L12ScrollRectAdapter`2": "OSA`2",
}
for _k, _v in _EXTRA.items():
    if _k in CFR and _v in CFR:
        PARENT[_k] = _v
        # 同时给 decl 形式挂上
        for _d in list(PARENT) + list(GR.keys() and []):
            pass
for _k, _g in GR.items():
    _d = _g.get("decl") or ""
    if not _d: continue
    for _n in range(1, 4):
        _key = "%s`%d" % (_d.split("<")[0], _n)
        if _key in _EXTRA and _key in CFR:
            PARENT[_d] = _EXTRA[_key]
            break

def chain_rmap(decl, cname, depth=0, seen=None):
    """继承链合并运行时字段映射：只用「名字唯一」的表，防跨类串字段"""
    if depth > 8: return {}
    if seen is None: seen = set()
    if decl in seen: return {}
    if decl: seen.add(decl)
    out = {}
    for cn in cand_names(decl, cname):
        if cn in CFR and _cfr_unique(cn):
            out.update(CFR[cn])
            break
    if not out:
        for cn in cand_names(decl, cname):
            if cn in CMI and _cmr_unique(cn):
                out.update(CMI[cn])
                break
    p = PARENT.get(decl)
    if p:
        out.update(chain_rmap(p, p, depth + 1, seen))
    return out

# 清理临时变量
try:
    del _EXTRA, _k, _v, _d, _n, _key
except Exception:
    pass

EXEC_VA = 0x6e807dd000
EXEC_FO = 0x732a000
SO = None
for c in ("/data/local/tmp/libil2cpp.so", "/root/libil2cpp_fixed.so"):
    if os.path.exists(c): SO = c; break
SM = None
if SO:
    _f = open(SO, "rb")
    SM = mmap.mmap(_f.fileno(), 0, access=mmap.ACCESS_READ)
    _f.close()
SOSZ = len(SM) if SM else 0
CS = cs64.Capstone() if SM else None

def cb(va, n):
    fo = EXEC_FO + (va - EXEC_VA)
    if fo < 0 or fo >= SOSZ: return b""
    return SM[fo:fo + n]

_MS_CACHE = {}
def msize(va):
    r = _MS_CACHE.get(va)
    if r is not None: return r
    r = _msize_raw(va)
    _MS_CACHE[va] = r
    return r
def _msize_raw(va):
    i = bisect.bisect_right(CODEADDR, va)
    if i < len(CODEADDR):
        d = CODEADDR[i] - va
        if 4 <= d <= 0x800: return d
    return 0x200

CS_KW = set("""abstract as base bool break byte case catch char checked class const
continue decimal default delegate do double else enum event explicit extern false
finally fixed float for foreach goto if implicit in int interface internal is lock
long namespace new null object operator out override params private protected public
readonly ref return sbyte sealed short sizeof stackalloc static string struct switch
this throw true try typeof uint ulong unchecked unsafe ushort using virtual void
volatile while""".split())

def sid(s, dflt="_"):
    if not s: return dflt
    s = str(s).replace("`", "_")
    s = re.sub(r"[^A-Za-z0-9_]", "_", s)
    if not s: return dflt
    if s[0].isdigit(): s = "_" + s
    if s in CS_KW: s = "@" + s
    return s

COND = {"eq":"==","ne":"!=","lt":"<","le":"<=","gt":">","ge":">=","hi":">","hs":">=",
        "ls":"<=","lo":"<","mi":"<","pl":">=","cs":">=","cc":"<","vs":"!=","vc":"=="}
OPP  = {"==":"!=","!=":"==","<":">=",">=":"<",">":"<=","<=":">"}

_DIS_CACHE = {}
def disasm(va, n):
    if not CS: return []
    key = (va, n)
    r = _DIS_CACHE.get(key)
    if r is not None: return r
    r = list(CS.disasm(cb(va, n), va))
    if len(_DIS_CACHE) > 200000: _DIS_CACHE.clear()
    _DIS_CACHE[key] = r
    return r

def is_il2cpp_thunk(ins):
    """停用：ldr xN,[x1,#0x20] 在正常方法里也常见，误伤大量真实函数体。
    宁可留下可疑代码，也不擦掉真函数体。"""
    return False

def split_blocks(ins):
    if not ins: return [], {}
    lead = {ins[0][0]}
    for i, (a, mn, op) in enumerate(ins):
        o = [x.strip() for x in op.split(",")] if op else []
        t = None
        if mn == "b" or mn.startswith("b."):
            try: t = int(o[0].lstrip("#"), 16)
            except: t = None
        elif mn in ("cbz","cbnz","tbz","tbnz"):
            try: t = int(o[-1].lstrip("#"), 16)
            except: t = None
        if t is not None: lead.add(t)
        if i + 1 < len(ins) and (mn in ("b","br","ret") or mn.startswith("b.")
                                 or mn in ("cbz","cbnz","tbz","tbnz")):
            lead.add(ins[i+1][0])
    blocks, cur = [], []
    for rec in ins:
        if rec[0] in lead and cur:
            blocks.append(cur); cur = []
        cur.append(rec)
    if cur: blocks.append(cur)
    return blocks, {b[0][0]: i for i, b in enumerate(blocks)}

def term_of(b):
    a, mn, op = b[-1]
    o = [x.strip() for x in op.split(",")] if op else []
    if mn == "b":
        try: return ("jmp", int(o[0].lstrip("#"), 16))
        except: return ("other", None)
    if mn.startswith("b."):
        try: return ("cond", int(o[0].lstrip("#"), 16))
        except: return ("other", None)
    if mn in ("cbz","cbnz","tbz","tbnz"):
        try: return ("cond", int(o[-1].lstrip("#"), 16))
        except: return ("other", None)
    if mn == "ret": return ("ret", None)
    if mn == "br":  return ("tail", None)
    return ("fall", None)


class D:
    def __init__(self, g, is_static, pnames, is_void=True, extra_fields=None, mnames=None, decl="", rmap=None, cname=""):
        self.is_static = is_static
        self.is_void = is_void
        self.decl = decl
        self.cname = cname
        self.rmap = dict(rmap or {})
        self.mnames = list(mnames or [])
        self.tclass = cname or decl or ""
        self.gkey = None
        self.g = g
        # 同时保留完整声明名（含泛型参数），用于类型表精确查找
        self.tdecl = decl or cname or ""
        self.off2idx = {}
        self.fmap = {}
        self.ftype = {}
        gfields = list(g.get("fields", {}).items())
        # 1) groups_final 偏移 -> 直接真名
        for nm, v in gfields:
            off = v[0] if isinstance(v, (tuple, list)) else 0
            if off is not None and off not in self.fmap:
                self.fmap[off] = sid(nm)
        # 2) 偏移 -> metadata 序号
        if self.mnames:
            goffs = sorted({v[0] if isinstance(v, (tuple, list)) else 0 for _n, v in gfields})
            if goffs and len(goffs) == len(self.mnames):
                # 数量一致：按顺序一一对应
                for i, off in enumerate(goffs):
                    self.off2idx[off] = i
            else:
                # 数量不一致：绝不按 8 字节硬凑偏移（会把 ScrollViewSizeChanged 安到 0x20）
                # 只用真实偏移数据，凑不出来的留给 m_SlotXXX
                pass
        # 3) DiffableCs 只补类型（泛型类的 FD 数据不可信，跳过）
        if extra_fields and "<" not in (self.decl or ""):
            for nm, (off, typ) in extra_fields.items():
                if nm.startswith("<"): continue
                if off in self.fmap:
                    self.ftype[off] = typ
                else:
                    self.fmap[off] = sid(nm)
                    self.ftype[off] = typ
        self.reg = {}
        self.lines = []
        self.cmp = None
        self.thisreg = None if is_static else 0
        self.thisalias = set()
        self.pnames = pnames
        self.locals = set()
        self.tmpn = 0
        self.slot = {}
        self.kown = {}
        self.aux = set()
        self.pending = None

    def flush_call(self, ind):
        """未消费的挂起调用 -> 独立语句"""
        if not self.pending: return
        recv, txt = self.pending
        self.pending = None
        if recv:
            self.lines.append((ind, "%s.%s;" % (recv, txt)))
        else:
            self.lines.append((ind, "%s;" % txt))

    def clear_pending_marks(self):
        """清掉所有未消费的挂起标记，防止泄漏到输出"""
        self.pending = None
        for k, v in list(self.reg.items()):
            if v == "\x00PENDING\x00":
                self.reg[k] = "null"

    def take_pending(self, emit=False):
        """读取挂起调用的表达式；emit=True 时同时把调用落成独立语句"""
        if not self.pending: return None
        recv, txt = self.pending
        self.pending = None
        expr = ("%s.%s" % (recv, txt)) if recv else txt
        if emit:
            self.lines.append((self.ind, "%s;" % expr))
        return expr

    def tmp(self):
        self.tmpn += 1
        nm = "v%d" % self.tmpn
        self.locals.add(nm)
        return nm

    def lit_big(self, e):
        try: return abs(int(e)) > 0x10000
        except: return False

    def r(self, a):
        a = a.strip()
        if a in ("xzr","wzr"): return "0"
        if a in ("sp","wsp"): return "\x00SP\x00"
        m = re.fullmatch(r"[xXwW](\d{1,2})", a)
        if m:
            n = int(m.group(1))
            if n == 31: return "0"
            k = "X%d" % n
            if k in self.reg:
                e = self.reg[k]
                if e == "\x00PENDING\x00":
                    p = self.take_pending(emit=True)
                    self.reg[k] = p if p else "null"
                    return self.reg[k]
                if "\x00" in e: return e
                if self.lit_big(e): return "0"
                return e
            if n == self.thisreg: return "this"
            idx = n if self.is_static else n - 1
            if 0 <= idx < len(self.pnames): return self.pnames[idx]
            return "\x00UNDEF\x00"
        m = re.fullmatch(r"[sSdDqQhHbB](\d{1,2})", a)
        if m:
            k = "F" + m.group(1)
            if k in self.reg:
                e = self.reg[k]
                if self.lit_big(e): return "0f"
                return e
            return "0f"
        return a

    def sr(self, a, e):
        a = a.strip()
        m = re.fullmatch(r"[xXwW](\d{1,2})", a)
        if m:
            n = int(m.group(1))
            if n == 31: return
            self.reg["X%d" % n] = e or "0"
            return
        m = re.fullmatch(r"[sSdDqQhHbB](\d{1,2})", a)
        if m: self.reg["F"+m.group(1)] = e or "0f"

    def mem(self, s):
        s = s.strip().rstrip("!")
        m = re.match(r"\[(\w+)(?:,\s*(#?-?(?:0x)?[0-9a-fA-F]+|-?\d+))?\]$", s)
        if m:
            try: off = int(m.group(2).lstrip("#"), 0) if m.group(2) else 0
            except: off = 0
            return m.group(1), off
        return None, None

    def fld(self, base, off):
        """基址+偏移 -> 合法 C# 成员访问"""
        if off is None or base is None: return None
        m = re.fullmatch(r"[xX](\d{1,2})", base.strip())
        if not m: return None
        n = int(m.group(1))
        if n == self.thisreg and off in self.fmap:
            return "this." + self.fmap[off]
        return None          # 非 this 成员一律不猜

    def ldr_expr(self, base, off):
        """ldr 的目标表达式：运行时真实字段名优先"""
        # this + 常量 的派生基址：把偏移累加进 off
        bv0 = self.r(base) if base else None
        if bv0 and bv0.startswith("\x00TOFF\x00"):
            try: base_off = int(bv0.split("\x00")[2])
            except Exception: base_off = 0
            if base_off >= 0 and off is not None:
                off = base_off + off
                base = "x%d" % self.thisreg if self.thisreg is not None else base
        m = re.fullmatch(r"[xX](\d{1,2})", (base or "").strip())
        if not m or off is None:
            return None
        if int(m.group(1)) == self.thisreg and off == 0:
            # this 的对象头：不产生字段访问
            return None
        bv = self.r(base)
        is_this = (int(m.group(1)) == self.thisreg) or (bv == "this")
        if is_this and off == 0:
            # 对象头：klass 指针，不是字段
            return None
        if not is_this:
            # 非 this 基址：链式字段解析
            return ldr_chain(bv, off)
        # 1) 运行时 FieldInfo 真名（最高可信）
        if off in self.rmap:
            nm = sid(self.rmap[off])
            self.note_type("this." + nm, off)
            return "this." + nm
        # 2) metadata 序号映射
        idx = self.off2idx.get(off)
        if idx is not None and idx < len(self.mnames):
            nm = sid(self.mnames[idx])
            self.note_type("this." + nm, off)
            return "this." + nm
        p = self.fld(base, off)
        if p: return p
        # 只用本类（含继承链）真实字段名
        nm = self.field_by_off(off)
        if not nm:
            nm = mk_reserved(off)
        self.aux.add(nm)
        self.note_type("this." + nm, off)
        return "this." + nm

    def field_by_off(self, off):
        """在当前类（含继承链）中按偏移找字段名"""
        gk = fields_of_group(getattr(self, "gkey", None))
        if gk:
            e = gk.get(off)
            if e:
                n2 = norm_field_name(e[0])
                if n2: return sid(n2)
        # 文件名规范名（OSA_T1__T2_）-> 真实 klass 字段表
        _nkey = _gk(getattr(self, "fname", None) or self.tdecl or self.tclass)
        _kn = _build_sid2k().get(_nkey) if _nkey else None
        if _kn and _kn in FTYP:
            e = FTYP[_kn].get(off)
            if e:
                n2 = norm_field_name(e[0])
                if n2: return sid(n2)
        # 声明序对齐（针对 klass 字段表缺失的类）
        sm = self.slotmap()
        if sm:
            n3 = sm.get(off)
            if n3: return sid(n3)
        for tk in (self.tdecl, self.tclass):
            if not tk: continue
            fl = tfields(tk)
            e = fl.get(off)
            if e:
                n2 = norm_field_name(e[0])
                if n2: return sid(n2)
        # 字节级访问（bool/byte 字段）：归到最近的字段起始偏移
        for align in (8, 4, 2):
            base = off & ~(align - 1)
            if base == off: continue
            for src in (gk, sm):
                if src:
                    e = src.get(base) if (src is sm) else src.get(base)
                    if e:
                        n2 = norm_field_name(e[0]) if isinstance(e, tuple) else e
                        if n2: return sid(n2)
            for tk in (self.tdecl, self.tclass):
                if not tk: continue
                fl = tfields(tk)
                e = fl.get(base)
                if e:
                    n2 = norm_field_name(e[0])
                    if n2: return sid(n2)
        return None

    def slotmap(self):
        if not hasattr(self, "_sm"):
            self._sm = build_slotmap(self.gkey, self.g) if self.gkey else {}
        return self._sm

    def note_type(self, expr, off):
        """记录 this.<字段> 的类型，供链式解析"""
        gk = fields_of_group(getattr(self, "gkey", None))
        e = gk.get(off) if gk else None
        if e and e[1]:
            TYPE_OF[expr] = e[1]
            return
        for tk in (self.tdecl, self.tclass):
            if not tk: continue
            fl = tfields(tk)
            if off in fl:
                nm, tn = fl[off]
                n2 = norm_field_name(nm)
                if tn:
                    TYPE_OF[expr] = tn
                elif n2:
                    g = _guess_container(n2)
                    if not g:
                        # 用该方法组实际访问的偏移，反推 _Params 这类嵌套类型
                        ch2 = getattr(self, "_chain_offs", None)
                        g = _field_type_by_name(self.tdecl or self.tclass, n2, ch2)
                    if g: TYPE_OF[expr] = g
                return

    def neg(self, c):
        if c == "false": return "true"
        if c == "true": return "false"
        mm = re.fullmatch(r"(.+?) (==|!=|<=|>=|<|>) (.+)", c)
        if mm: return "%s %s %s" % (mm.group(1), OPP[mm.group(2)], mm.group(3))
        return "!(%s)" % c

    def blk(self, b, ind):
        self.ind = ind
        for (a, mn, ops) in b:
            o = [x.strip() for x in ops.split(",")] if ops else []
            if mn in ("nop","dmb","isb","dsb","bti","prfm","hint","mrs","msr",
                      "paciasp","autiasp","pacibsp","autibsp","retaa","retab"):
                continue
            if mn in ("adrp","adr"):
                try: self.sr(o[0], str(int(o[1].lstrip("#"), 16)))
                except: pass
                continue
            if mn == "mov":
                if len(o) >= 2:
                    if o[1].startswith("#"):
                        v = o[1].lstrip("#")
                        try: self.sr(o[0], str(int(v, 0)))
                        except: self.sr(o[0], "0")
                        continue
                    dm = re.fullmatch(r"[xXwW](\d{1,2})", o[0])
                    sm = re.fullmatch(r"[xXwW](\d{1,2})", o[1])
                    if dm and sm:
                        src = int(sm.group(1))
                        dst = int(dm.group(1))
                        # mov xN, x0 (x0 是 this)：xN 记为 this 别名，但 thisreg 不变
                        if self.thisreg is not None and src == self.thisreg:
                            self.thisalias.add(dst)
                            self.reg["X%d" % dst] = "this"
                            continue
                        if dst in self.thisalias and src != self.thisreg:
                            self.thisalias.discard(dst)
                        if self.thisreg is not None and dst == self.thisreg:
                            continue
                    self.sr(o[0], self.r(o[1]))
                continue
            if mn in ("stp","ldp","str","ldr","stur","ldur","strb","sturb","strh","sturh",
                      "ldrb","ldurb","ldrh","ldurh","ldrsw","ldrsb","ldrsh"):
                if len(o) < 2: continue
                if mn in ("stp","ldp"):
                    if "sp" in ops: continue
                    base, off = self.mem(",".join(o[2:]))
                    stores = (mn == "stp")
                else:
                    base, off = self.mem(",".join(o[1:]))
                    stores = mn.startswith("st")
                p = self.ldr_expr(base, off)
                if stores:
                    if p:
                        val = self.r(o[0])
                        if val != "0" and "\x00" not in val:
                            self.lines.append((ind, "%s = %s;" % (p, val)))
                        if mn == "stp" and off is not None:
                            v2 = self.r(o[1])
                            p2 = self.ldr_expr(base, off + 8)
                            if p2 and v2 != "0" and "\x00" not in v2:
                                self.lines.append((ind, "%s = %s;" % (p2, v2)))
                else:
                    # ldr xK, [xObj]（off==0）-> xK 持有 xObj 的 klass
                    if off == 0 and base:
                        bm0 = re.fullmatch(r"[xX](\d{1,2})", base.strip())
                        dm0 = re.fullmatch(r"[xX](\d{1,2})", o[0].strip())
                        if bm0 and dm0:
                            owner = self.r(base)
                            if owner not in ("sp", "0", "null"):
                                self.kown["X%d" % int(dm0.group(1))] = owner
                    if p: self.sr(o[0], p)
                    elif off == 0:
                        bv0 = self.r(base) if base else "?"
                        if bv0 == "this":
                            # this 的 klass：用 this 自身作为 recv
                            self.sr(o[0], "\x00KLASS:this\x00")
                        else:
                            self.sr(o[0], "\x00KLASS:%s\x00" % bv0)
                    else:
                        # 链式字段：基址可能是数组元素寻址标记
                        bv = self.r(base) if base else None
                        if bv and bv.startswith("\x00ARR\x00"):
                            parts = bv.split("\x00")
                            arr = parts[2]; idx = parts[3]
                            if off % 8 == 0:
                                e = int(off // 8)
                                ie = idx if e == 0 else "(%s + %d)" % (idx, e)
                                self.sr(o[0], "%s[%s]" % (arr, ie))
                            else:
                                self.sr(o[0], "%s[%s].m_Off%x" % (arr, idx, off))
                            continue
                        # 基址本身是 (A + B) 形式 -> 数组元素访问
                        if bv and re.fullmatch(r"\(.+ \+ .+\)", bv.strip()) and off % 8 == 0:
                            e = int(off // 8)
                            m2 = re.fullmatch(r"\((.+) \+ (.+)\)", bv.strip())
                            if m2:
                                a1, a2 = m2.group(1), m2.group(2)
                                ie = a2 if e == 0 else "(%s + %d)" % (a2, e)
                                self.sr(o[0], "%s[%s]" % (a1, ie))
                                continue
                        ch = ldr_chain(bv, off)
                        if ch:
                            self.sr(o[0], ch)
                        elif bv and "\x00" not in bv and bv not in ("0","null","this") \
                             and not re.fullmatch(r"-?\d+", bv) \
                             and not re.fullmatch(r"0[xX][0-9a-fA-F]+", bv):
                            nm = UNITY_LAYOUT.get(off) or mk_reserved(off)
                            self.aux.add(nm)
                            tp2 = _semantic_type(off, base)
                            self.sr(o[0], "%s.%s" % (bv, nm))
                            TYPE_OF["%s.%s" % (bv, nm)] = tp2
                        else:
                            self.sr(o[0], "\x00UNDEF\x00")
                    if mn == "ldp" and off is not None:
                        p2 = self.fld(base, off + 8)
                        self.sr(o[1], p2 if p2 else "0")
                        # ldp xA,xB,[klass,#off] -> A=+off, B=+off+8
                        bm2 = re.fullmatch(r"[xX](\d{1,2})", (base or "").strip())
                        if bm2:
                            bro = "X%d" % int(bm2.group(1))
                            own2 = self.kown.get(bro)
                            for reg_i, slot_off in ((o[0], off), (o[1], off + 8)):
                                dm2 = re.fullmatch(r"[xX](\d{1,2})", reg_i.strip())
                                if dm2:
                                    rk = "X%d" % int(dm2.group(1))
                                    self.slot[rk] = slot_off
                                    if own2: self.kown[rk] = own2
                    # 记录 klass 槽位：ldr xN, [klassreg, #off]
                    if off and base:
                        bm = re.fullmatch(r"[xX](\d{1,2})", base.strip())
                        dm = re.fullmatch(r"[xX](\d{1,2})", o[0].strip())
                        if bm and dm:
                            rk = "X%d" % int(dm.group(1))
                            self.slot[rk] = off
                            bv = self.r(base)
                            if bv and bv.startswith("\x00KLASS:"):
                                bv = bv[7:-1]
                            if bv and "\x00" not in bv:
                                self.kown[rk] = bv
                    # ldr xK, [xObj] 且 off==0 -> xK 是 xObj 的 klass
                    if off == 0 and base:
                        bm3 = re.fullmatch(r"[xX](\d{1,2})", base.strip())
                        dm3 = re.fullmatch(r"[xX](\d{1,2})", o[0].strip())
                        if bm3 and dm3:
                            owner = self.r(base)
                            if owner not in ("sp", "0", "null"):
                                self.kown["X%d" % int(dm3.group(1))] = owner
                continue
            if mn in ("movz","movn","movk","orr","and"):
                if len(o) < 2: continue
                if mn == "movk":
                    sh = 0
                    if len(o) > 2:
                        try: sh = int(o[2].replace("lsl","").replace("#",""), 0)
                        except: sh = 0
                    try: v = int(o[1].lstrip("#"), 0)
                    except: v = 0
                    key = "X" + o[0].strip().lstrip("wWxX").rjust(1,"0")
                    m0 = re.fullmatch(r"[xXwW](\d{1,2})", o[0])
                    cur = self.reg.get("X%d" % int(m0.group(1)), "0") if m0 else "0"
                    try: curi = int(cur)
                    except: curi = 0
                    self.sr(o[0], str(curi | (v << sh)))
                    continue
                if mn in ("orr","and") and len(o) >= 3 and o[2] in ("xzr","wzr"):
                    self.sr(o[0], self.r(o[1])); continue
                if o[1].startswith("#"):
                    v = o[1].lstrip("#")
                    try:
                        iv = int(v, 0)
                        self.sr(o[0], str((~iv) & 0xFFFFFFFF) if mn == "movn" else str(iv))
                    except: self.sr(o[0], "0")
                else:
                    self.sr(o[0], self.r(o[1]))
                continue
            OM = {"add":"+","adds":"+","sub":"-","subs":"-","and":"&","orr":"|","eor":"^",
                  "mul":"*","lsl":"<<","lsr":">>","asr":">>","udiv":"/","sdiv":"/"}
            if mn in OM or mn in ("neg","mvn","madd","msub"):
                if len(o) < 2: continue
                # 数组元素寻址优先：add xB, xB, xI, lsl #k（k=2/3/4）
                if mn == "add" and len(o) >= 4 and o[0].strip() == o[1].strip() \
                   and re.match(r"lsl\s*#\s*(2|3|4)$", o[3].strip()):
                    base_e = self.r(o[1])
                    idx_e = self.r(o[2])
                    zb = "\x00" not in base_e and base_e not in ("0", "null")
                    zi = "\x00" not in idx_e and idx_e not in ("0",)
                    if zb and zi:
                        self.sr(o[0], "\x00ARR\x00%s\x00%s\x00" % (base_e, idx_e))
                        continue
                    if zb:
                        self.sr(o[0], "\x00ARR\x00%s\x00idx\x00" % base_e)
                        continue
                # 涉及 sp 的地址运算：结果不可在 C# 表达，直接丢弃
                if "sp" in ops or "wsp" in ops:
                    self.sr(o[0], "\x00SP\x00")
                    continue
                # this + 常量偏移：保留为可解析的基址标记（_ctor 里大量出现）
                if mn in ("add", "sub") and len(o) >= 3:
                    _b1 = self.r(o[1])
                    if _b1 == "this" and o[2].startswith("#"):
                        try:
                            _k = int(o[2].lstrip("#"), 0)
                        except Exception:
                            _k = None
                        if _k is not None:
                            if mn == "sub": _k = -_k
                            self.sr(o[0], "\x00TOFF\x00%d\x00" % _k)
                            continue
                if mn in ("neg","mvn"):
                    v = self.r(o[1])
                    if "\x00" in v:
                        self.sr(o[0], v); continue
                    self.sr(o[0], "(%s%s)" % ("-" if mn == "neg" else "~", v)); continue
                if mn in ("madd","msub"):
                    if len(o) < 4: continue
                    a1, a2, a3 = self.r(o[1]), self.r(o[2]), self.r(o[3])
                    if "\x00" in a1 + a2 + a3:
                        self.sr(o[0], "\x00SP\x00"); continue
                    self.sr(o[0], "(%s*%s%s%s)" % (a1, a2,
                            "+" if mn == "madd" else "-", a3)); continue
                # 任一侧是不可表达值：结果也不可表达
                if len(o) < 3: continue
                b1 = self.r(o[1])
                b2 = o[2].lstrip("#") if o[2].startswith("#") else self.r(o[2])
                # add x8, x8, x20, lsl #3 形式：基址 + 索引*8 -> 数组下标
                sh = ""
                if len(o) >= 4 and o[3].startswith("lsl"):
                    try:
                        s1 = int(o[3].replace("lsl","").replace("#",""), 0)
                        sh = " << %d" % s1
                    except Exception:
                        sh = ""
                if "\x00" in (b1 or "") or "\x00" in (b2 or ""):
                    self.sr(o[0], "\x00SP\x00"); continue
                if mn == "add" and sh in (" << 3", " << 2", " << 4") and o[0] == o[1]:
                    # 数组元素寻址：base + idx*elemsize
                    self.sr(o[0], "\x00ARR\x00%s\x00%s\x00" % (b1, b2))
                    continue
                if self.thisreg is not None and ("this" in (b1, b2)):
                    self.sr(o[0], "\x00SP\x00"); continue
                if re.fullmatch(r"0x[0-9a-fA-F]+", b2 or ""):
                    try: b2 = str(int(b2, 16))
                    except: pass
                self.sr(o[0], "(%s %s %s%s)" % (b1, OM[mn], b2, sh))
                continue
            if mn in ("cmp","cmn","tst","fcmp"):
                L = self.r(o[0])
                R = o[1].lstrip("#") if o[1].startswith("#") else self.r(o[1])
                self.cmp = (L, R)
                continue
            if mn == "cset":
                c = COND.get(o[1].lstrip("b."), "==")
                cp = self.cmp or ("0","0")
                L, R = cp[0], cp[1]
                def _n(x):
                    try: return int(x, 0)
                    except: return None
                nl, nr = _n(L), _n(R)
                if nl is not None and nr is not None:
                    res = (nl != nr) if c == "!=" else (nl == nr) if c == "==" else \
                          (nl < nr) if c == "<" else (nl <= nr) if c == "<=" else \
                          (nl > nr) if c == ">" else (nl >= nr) if c == ">=" else None
                    self.sr(o[0], "1" if res else "0"); continue
                if "\x00" in (L or "") or "\x00" in (R or ""):
                    self.sr(o[0], "0"); continue
                self.sr(o[0], "(%s %s %s ? 1 : 0)" % (L, c, R)); continue
            if mn == "csel":
                c = COND.get(o[3].lstrip("b."), "==")
                cp = self.cmp or ("0","0")
                L, R = cp[0], cp[1]
                def _n2(x):
                    try: return int(x, 0)
                    except: return None
                nl, nr = _n2(L), _n2(R)
                if nl is not None and nr is not None:
                    res = (nl != nr) if c == "!=" else (nl == nr) if c == "==" else \
                          (nl < nr) if c == "<" else (nl <= nr) if c == "<=" else \
                          (nl > nr) if c == ">" else (nl >= nr) if c == ">=" else None
                    self.sr(o[0], self.r(o[1]) if res else self.r(o[2])); continue
                if "\x00" in (L or "") or "\x00" in (R or ""):
                    self.sr(o[0], "0"); continue
                self.sr(o[0], "(%s %s %s ? %s : %s)" % (cp[0], c, cp[1],
                        self.r(o[1]), self.r(o[2]))); continue
            if mn in ("bl","blr"):
                t = None
                if mn == "bl":
                    try: t = int(o[0].lstrip("#"), 16)
                    except: t = None
                # 先落盘上一条未消费的调用
                self.flush_call(ind)
                av = []
                for i in range(6):
                    e = self.r("x%d" % i)
                    if e == "this":
                        av.append("this"); continue
                    if e in ("0","\x00UNDEF\x00","\x00SP\x00"): continue
                    if "\x00" in e: continue
                    av.append(e)
                name = A2N.get(t) if t else None
                callee = None
                recv = None
                if name:
                    callee = sid(name.split(".")[-1])
                elif mn == "blr":
                    kreg0 = o[0].strip() if o else ""
                    mk = re.fullmatch(r"[xX](\d{1,2})", kreg0)
                    kreg = "X%d" % int(mk.group(1)) if mk else kreg0
                    sl = self.slot.get(kreg)
                    owner = self.kown.get(kreg)
                    # owner 形如 \x00KLASS:obj\x00 -> 取真实对象
                    if owner and owner.startswith("\x00KLASS:"):
                        owner = owner[7:-1]
                    if sl:
                        recv = owner if owner else "this"
                        nm = find_slot(self.decl, self.cname, sl)
                        if nm:
                            callee = sid(nm)
                        else:
                            callee = "__vfunc_0x%x" % sl
                if callee:
                    call_txt = "%s(%s)" % (callee, ", ".join(av))
                    if recv and "\x00" in recv:
                        # 接收者不可表达：整条调用丢弃
                        self.sr("x0", "null")
                        continue
                    self.pending = (recv, call_txt)
                    self.sr("x0", "\x00PENDING\x00")
                else:
                    self.sr("x0", "null")
                continue
            if mn == "ret":
                rv = self.r("x0")
                self.flush_call(ind)
                if self.is_void:
                    self.lines.append((ind, "return;"))
                elif "\x00" in (rv or "") or rv in ("0",):
                    self.lines.append((ind, "return null;"))
                else:
                    self.lines.append((ind, "return %s;" % rv))
                continue
            if mn == "br":
                rv = self.r("x0")
                if self.is_void:
                    self.lines.append((ind, "return;"))
                elif rv in ("0","null","this"):
                    self.lines.append((ind, "return null;"))
                else:
                    self.lines.append((ind, "return %s;" % rv))
                continue
        # 块末尾：把未消费的挂起调用落成独立语句
        self.flush_call(ind)

    def find_counter(self, blks):
        """识别 for 循环计数器：返回 {var, init, cmp, step}"""
        var = None; step = None; init = None
        # 第一遍：找 add xN, xN, #k
        for blk in blks:
            for (a, mn, ops) in blk:
                o = [x.strip() for x in ops.split(",")] if ops else []
                if mn in ("add","adds") and len(o) >= 3 and o[0] == o[1] \
                   and o[2].startswith("#"):
                    try: sv = int(o[2].lstrip("#"), 0)
                    except: continue
                    if 1 <= sv <= 8:
                        _rk = o[0].strip().lower()
                        _rv = self.r(_rk)
                        if "\x00" in (_rv or "") or _rv in (None, "0", "null", "this"):
                            _rv = "i"
                        if re.fullmatch(r"[xwXW]\d{1,2}", _rv or ""):
                            _rv = "i"
                        var = _rv
                        step = str(sv)
        if not var: return None
        # 第二遍：找该变量的 0 初始化
        for blk in blks:
            for (a, mn, ops) in blk:
                o = [x.strip() for x in ops.split(",")] if ops else []
                if mn == "mov" and len(o) >= 2 and o[1] in ("xzr","wzr"):
                    reg = o[0].strip().lower()
                    if reg.replace("x","") == var.replace("x",""):
                        init = "0"
        cp = self.cmp
        cmpv = None
        if cp and "\x00" not in (cp[0] or "") and "\x00" not in (cp[1] or "") \
           and cp[1] != "this":
            cmpv = "%s < %s" % (cp[0], cp[1])
        return {"var": var, "init": init, "cmp": cmpv, "step": step or "1"}

    def cexpr(self, b):
        """返回 fallthrough 段（i+1..t-1）执行的 C# 条件 = !(跳转条件)"""
        a, mn, op = b[-1]
        o = [x.strip() for x in op.split(",")] if op else []
        if mn in ("cbz","cbnz"):
            v = self.r(o[0])
            if v == "this": return "false" if mn == "cbz" else "true"
            if v in ("0","null"): return "false" if mn == "cbz" else "true"
            if "\x00" in v: return "false"
            return "%s %s null" % (v, "!=" if mn == "cbz" else "==")
        if mn in ("tbz","tbnz"):
            try: bit = int(o[1].lstrip("#"), 0)
            except: bit = 0
            v = self.r(o[0])
            if "\x00" in v: return "false"
            return "((%s >> %d) & 1) %s 0" % (v, bit, "!=" if mn == "tbz" else "==")
        if mn.startswith("b."):
            c = COND.get(mn[2:], "==")
            cp = self.cmp
            if not cp: return "false"
            if cp[0] == "this" or cp[1] == "this": return "false"
            opp = OPP.get(c, c)
            # 两侧都是常量：结果确定
            L, R = cp[0], cp[1]
            def _num(x):
                try: return int(x, 0)
                except: return None
            nl, nr = _num(L), _num(R)
            if nl is not None and nr is not None:
                v = (nl != nr) if c == "ne" else (nl == nr) if c == "eq" else \
                    (nl < nr) if c == "lt" else (nl <= nr) if c == "le" else \
                    (nl > nr) if c == "gt" else (nl >= nr) if c == "ge" else None
                if v is None: return "false"
                return "true" if v else "false"
            if re.fullmatch(r"v\d+", L) or re.fullmatch(r"v\d+", R):
                return "OPAQUE|%s %s %s|%s %s %s" % (L, c, R, L, opp, R)
            if "\x00" in (L or "") or "\x00" in (R or ""):
                # 任一操作数不可表达：保留原条件形式，供 while/if 使用
                return "OPAQUE|%s %s %s|%s %s %s" % (L.replace("\x00UNDEF\x00","?").replace("\x00SP\x00","?"),
                                                    c,
                                                    R.replace("\x00UNDEF\x00","?").replace("\x00SP\x00","?"),
                                                    L.replace("\x00UNDEF\x00","?").replace("\x00SP\x00","?"),
                                                    opp,
                                                    R.replace("\x00UNDEF\x00","?").replace("\x00SP\x00","?"))
            return "%s %s %s" % (L, opp, R)
        return "false"

    def run(self, code):
        if not code or not CS: return [], set()
        ins = disasm(code, msize(code))
        if not ins: return [], set()
        # 本方法里所有常量偏移（供链式类型反推）
        self._chain_offs = set()
        for (_a, _mn, _op) in ins:
            if not (_mn.startswith("ld") or _mn.startswith("st")): continue
            for _m in re.finditer(r"\[\s*[xw]\d+\s*,\s*#(0x[0-9a-fA-F]+|\d+)\]", _op or ""):
                try: self._chain_offs.add(int(_m.group(1), 0))
                except Exception: pass
        blocks, bidx = split_blocks(ins)
        self.walk(blocks, bidx, 0, len(blocks), 2)
        self.flush_call(2)
        self.clear_pending_marks()
        # 最终防线：清掉任何残留标记
        clean = []
        for ind, txt in self.lines:
            if "\x00" in txt: continue
            clean.append((ind, txt))
        return clean, self.locals

    def find_backedge(self, blocks, bidx, lo, hi):
        """在 [lo,hi) 内找回边，但目标必须 >= lo"""
        for j in range(lo, hi):
            k, tgt = term_of(blocks[j])
            if k != "cond": continue
            t = bidx.get(tgt)
            if t is None: continue
            if lo <= t <= j:
                return (j, t)
        return None

    def has_backedge(self, blocks, bidx, lo, hi):
        return self.find_backedge(blocks, bidx, lo, hi) is not None

    def find_loops(self, blocks, bidx, lo, hi):
        """返回 [(header, latch)] 所有循环对：header 有出口跳到 latch 之后"""
        out = []
        for j in range(lo, hi):
            k, tgt = term_of(blocks[j])
            if k != "cond": continue
            t = bidx.get(tgt)
            if t is None: continue
            if lo <= t <= j:
                # j 是 latch，t 是 header
                out.append((t, j))
        return out

    def walk(self, blocks, bidx, lo, hi, ind):
        if ind > 24 or hi <= lo: return
        i = lo
        while i < hi:
            if len(self.lines) > 2500: return
            # 当前块是否是某循环的 header？
            loops = self.find_loops(blocks, bidx, i, hi)
            hdr = None
            for (h, lat) in loops:
                if h == i and lat > i:
                    hdr = (h, lat); break
            if hdr:
                h, lat = hdr
                # header 块的判断：条件成立则跳出循环
                self.blk(blocks[h][:-1], ind)
                cond = self.cexpr(blocks[h])
                # header 跳转 = 退出条件
                if cond.startswith("OPAQUE|"):
                    _, raw, ft = cond.split("|", 2)
                    keep = raw
                elif cond == "false":
                    keep = "true"
                elif cond == "true":
                    keep = None
                else:
                    keep = self.neg(cond)
                if keep:
                    # 执行 latch 块让计数器/比较就位
                    self.blk(blocks[lat][:-1], ind)
                    lcond = self.cexpr(blocks[lat])
                    ctr = self.find_counter(blocks[h:lat + 1])
                    hstr = "while (%s)" % keep
                    if ctr and ctr.get("init") is not None and ctr.get("cmp"):
                        hstr = "for (%s = %s; %s; %s += %s)" % (
                            ctr["var"], ctr["init"], ctr["cmp"],
                            ctr["var"], ctr.get("step", "1"))
                    n0 = len(self.lines)
                    self.lines.append((ind, hstr))
                    self.lines.append((ind, "{"))
                    before = len(self.lines)
                    self.walk(blocks, bidx, h + 1, lat, ind + 1)
                    self.lines.append((ind, "}"))
                    if len(self.lines) == before + 1:
                        del self.lines[n0:]
                i = lat + 1
                continue
            b = blocks[i]
            k, tgt = term_of(b)
            if k == "cond" and tgt in bidx:
                t = bidx[tgt]
                # 跳转目标在区间外：整个剩余都是 fallthrough
                if not (i < t < hi):
                    if i < t and t >= hi:
                        self.blk(b[:-1], ind)
                        cond = self.cexpr(b)
                        if cond.startswith("OPAQUE|"):
                            _, raw_cond, _ft = cond.split("|", 2)
                            nc = raw_cond
                        elif cond == "false":
                            nc = "true"
                        elif cond == "true":
                            nc = None
                        else:
                            nc = self.neg(cond)
                        if nc is None or nc == "true" or "?" in nc:
                            # 条件含未定义操作数：不生成假分支，直接平铺，保留真实函数体
                            self.walk(blocks, bidx, i + 1, hi, ind)
                            return
                        n0 = len(self.lines)
                        self.lines.append((ind, "if (%s)" % nc))
                        self.lines.append((ind, "{"))
                        before = len(self.lines)
                        self.walk(blocks, bidx, i + 1, hi, ind + 1)
                        self.lines.append((ind, "}"))
                        if len(self.lines) == before + 1:
                            del self.lines[n0:]
                        return
                if i < t <= hi:
                    self.blk(b[:-1], ind)
                    if not (t < hi):
                        # 跳转出口在区间外：生成 if 包裹剩余，或直接翻转
                        cond = self.cexpr(b)
                        if cond.startswith("OPAQUE|"):
                            _, raw_cond, _ft = cond.split("|", 2)
                            nc = raw_cond
                        elif cond == "false":
                            nc = "true"
                        elif cond == "true":
                            nc = None
                        else:
                            nc = self.neg(cond)
                        if nc is None or "?" in nc:
                            i += 1
                            continue
                        n0 = len(self.lines)
                        self.lines.append((ind, "if (%s)" % nc))
                        self.lines.append((ind, "{"))
                        before = len(self.lines)
                        self.walk(blocks, bidx, i + 1, hi, ind + 1)
                        self.lines.append((ind, "}"))
                        if len(self.lines) == before + 1:
                            del self.lines[n0:]
                        return
                    cond = self.cexpr(b)
                    if cond.startswith("OPAQUE|"):
                        _, raw_cond, ft_cond = cond.split("|", 2)
                        if "?" in raw_cond:
                            self.walk(blocks, bidx, i + 1, t, ind)
                            i = t
                            continue
                        n0 = len(self.lines)
                        self.lines.append((ind, "if (%s)" % raw_cond))
                        self.lines.append((ind, "{"))
                        before = len(self.lines)
                        self.walk(blocks, bidx, i + 1, t, ind + 1)
                        self.lines.append((ind, "}"))
                        if len(self.lines) == before + 1:
                            del self.lines[n0:]
                        i = t
                        continue
                    if cond == "true":
                        i += 1
                        continue
                    if cond == "false":
                        i = t
                        continue
                    n0 = len(self.lines)
                    self.lines.append((ind, "if (%s)" % cond))
                    self.lines.append((ind, "{"))
                    before = len(self.lines)
                    self.walk(blocks, bidx, i + 1, t, ind + 1)
                    self.lines.append((ind, "}"))
                    if len(self.lines) == before + 1:
                        del self.lines[n0:]
                    i = t
                    continue
            self.blk(b, ind)
            if k in ("ret", "tail"):
                return                              # 已 return，后续不可达
            i += 1


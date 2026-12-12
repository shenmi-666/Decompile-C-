import pickle, re, os, sys, time, io, contextlib, importlib.util

P = "/storage/emulated/0/Download/page_watch/"
sys.path.insert(0, P)
spec = importlib.util.spec_from_file_location("dhX", P + "_dec_head.py")
dh = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()):
    spec.loader.exec_module(dh)
disasm, msize, CS, sid = dh.disasm, dh.msize, dh.CS, dh.sid

DUMP = pickle.load(open(P + "dump_full.pkl", "rb"))     # 类列表（声明原文）
CMETH = pickle.load(open(P + "cls_meth.pkl", "rb"))
GLOB_METH = pickle.load(open(P + "glob_meth.pkl", "rb"))
GLOBAL_OFFS = {}     # 类名 -> [(mname, code, pcount, row)]
LOG = open("/tmp/G.log", "w", buffering=1)
OUT = "/tmp/Assembly-CSharp.cs"
os.makedirs(P + "out_final", exist_ok=True)

# dump 的简化类型 -> C#
TY = {
    "Void": "void", "Bool": "bool", "Int": "int", "UInt": "uint", "Long": "long",
    "ULong": "ulong", "Short": "short", "UShort": "ushort", "Byte": "byte",
    "SByte": "sbyte", "Char": "char", "Float": "float", "Double": "double",
    "String": "string", "Object": "object", "ValueType": "object",
    "Generic": "object", "T": "object",
}
def cty(t):
    t = (t or "Object").strip()
    return TY.get(t, "object")

def ident(n, dflt="_"):
    if not n:
        return dflt
    v = re.sub(r"[^0-9A-Za-z_]", "_", n)
    v = re.sub(r"_+", "_", v).strip("_")
    if not v or v[0].isdigit():
        v = "_" + v
    return v or dflt

# 参数解析："Float arg0, Bool arg1" -> [(type, name)]
def parse_params(s):
    s = (s or "").strip()
    if not s:
        return []
    out = []
    for i, part in enumerate(s.split(",")):
        part = part.strip()
        r = re.match(r"^(\S+)\s+(\S+)$", part)
        if r:
            out.append((r.group(1), r.group(2)))
        else:
            out.append(("Object", "arg%d" % i))
    return out

def reindent(lines, base):
    out = []
    depth = base
    for raw in lines:
        for ln in str(raw).split("\n"):
            t = ln.strip()
            if not t:
                out.append("")
                continue
            if t.startswith("}"):
                depth = max(base, depth - 1)
            out.append("    " * depth + t)
            o, c = t.count("{"), t.count("}")
            depth += (o - (c - 1)) if t.startswith("}") else (o - c)
            if depth < base:
                depth = base
    return out

def build_method_body(mname, code, pnames, offs, cname):
    """返回方法体行（不含大括号）"""
    if not code:
        return ["// no code"]
    ins = []
    try:
        ins = disasm(code, msize(code))
    except Exception:
        return ["// disasm failed"]
    if not ins:
        return ["// empty"]

    # 局部对象变量：扫到的 w 寄存器
    regs = set()
    for (a, mn, ops) in ins[:60]:
        if not ops:
            continue
        for r in re.finditer(r"\b[xXwW](\d{1,2})\b", ops):
            q = int(r.group(1))
            if q <= 7:
                regs.add(q)
    is_static = (mname == ".cctor")
    typed = []
    for r in sorted(regs):
        t = "object"
        typed.append("%s r%d" % (t, r))

    g = {"methods": {(mname, 0, 0): {"name": mname, "code": code}}}
    try:
        d = dh.D(g, is_static, pnames, False, None, [], cname, offs, cname)
        d.fname = cname
        body, locs = d.run(code)
    except Exception:
        body, locs = [], set()
    out = []
    decls = sorted(locs) if locs else []
    if decls:
        out.append("object %s;" % ", ".join(decls))
    if body:
        out.extend([t for _i, t in body])
    else:
        out.append("// ok")
    return out

def emit_class(c):
    decl = c["decl"]
    mods = c["mods"]
    ns = c["ns"]
    # 分离泛型参数
    gm = re.search(r"^(.*?)<(.+)>$", decl)
    if gm:
        base = gm.group(1).strip()
        gargs = [x.strip() for x in gm.group(2).split(",")]
    else:
        base = decl.strip()
        gargs = []
    cname = ident(base, "C")
    gdecl = "<%s>" % ", ".join(ident(a, "T%d" % i) for i, a in enumerate(gargs)) if gargs else ""

    # 基类/接口：dump 的 decl 形如 "Name : IFlatbufferObject"
    bases = ""
    if " : " in decl:
        bases = " : " + decl.split(" : ", 1)[1]

    # 字段：照抄 dump（类型 + 名字 + 偏移）
    fl = c["fields"]
    methods = c["methods"]
    mline = CMETH.get(base) or CMETH.get(decl) or []

    L = []
    ind = "    " if ns else ""
    if ns:
        L.append("namespace %s" % ns)
        L.append("{")
    kw = ("abstract " if "abstract" in mods else ("sealed " if "sealed" in mods else ""))
    L.append("%spublic %sclass %s%s%s" % (ind, kw, cname, gdecl, bases))
    L.append("%s{" % ind)

    for (fname, ftype, off) in fl:
        L.append("%s    private %s %s; // 0x%x" % (ind, cty(ftype), ident(fname, "f_%x" % off), off))
    if fl:
        L.append("")

    # 方法体：用真实 code
    byname = {}
    for (mn, ca, pc, row) in mline:
        byname.setdefault(mn, []).append((ca, pc))
    offs = {o: ident(fn) for (fn, ft, o) in fl}
    if fl:
        fl_sorted = sorted([(o, ident(fn)) for (fn, ft, o) in fl])
        def _nearest(off):
            best = None; bd = 1 << 30
            for (o2, n2) in fl_sorted:
                d2 = abs(o2 - off)
                if d2 < bd:
                    bd = d2; best = n2
            return best
        for k in range(0x8, 0x4000, 4):
            if k not in offs:
                offs[k] = _nearest(k)
        # 把本类字段表注册到全局，供跨类链式访问解析
        GLOBAL_OFFS[ident(base)] = dict(offs)
        GLOBAL_OFFS[decl] = dict(offs)

    for (mname, mret, mpar) in methods:
        ps = parse_params(mpar)
        sig = ", ".join("%s %s" % (cty(t), ident(n, "arg%d" % i)) for i, (t, n) in enumerate(ps))
        cand = byname.get(mname) or []
        if not cand:
            cand = GLOB_METH.get(mname, [])
        code = None
        for item in cand:
            if len(item) == 3:
                ca, pc = item[1], item[2]
            else:
                ca, pc = item
            if ca and pc == len(ps):
                code = ca
                break
        if code is None:
            for item in cand:
                if len(item) == 3:
                    ca, pc = item[1], item[2]
                else:
                    ca, pc = item
                if ca:
                    code = ca
                    break
        pnames = [ident(n, "arg%d" % i) for i, (t, n) in enumerate(ps)]
        body = build_method_body(mname, code, pnames, offs, cname)
        if cty(mret) == "void":
            body = [re.sub(r"^\s*return\s+[^;]+;", "return;", b) for b in body]
            body = [("return;" if str(b).strip() == "return null;" else b) for b in body]
        L.append("%s    public %s %s(%s)" % (ind, cty(mret), ident(mname, "M"), sig))
        L.append("%s    {" % ind)
        for b in body:
            t = str(b).rstrip()
            L.append((ind + "        " + t) if t.strip() else "")
        L.append("%s    }" % ind)
        L.append("")

    if len(L) <= 2 + (1 if ns else 0):
        L.append("%s    // empty" % ind)
    L.append("%s}" % ind)
    if ns:
        L.append("}")
    return L

t0 = time.time()
SKIP = int(sys.argv[1]) if len(sys.argv) > 1 else 0
FP = open(OUT, "a" if SKIP else "w", encoding="utf-8", newline="")
FP.write("// Assembly-CSharp.dll\n// declarations copied from dump; bodies recovered from live il2cpp code\nusing System;\n\n")
n = 0
for c in DUMP:
    if c["dll"] != "Assembly-CSharp.dll":
        continue
    if n < SKIP:
        n += 1
        continue
    try:
        L = emit_class(c)
    except Exception as e:
        L = ["// class error: %s" % e]
    FP.write("\n".join(L) + "\n\n")
    FP.flush()
    n += 1
    if n % 50 == 0:
        LOG.write("%d  %.0fs\n" % (n, time.time() - t0))
FP.close()
LOG.write("DONE %d classes %.0fs\n" % (n, time.time() - t0))
print("DONE", n, flush=True)
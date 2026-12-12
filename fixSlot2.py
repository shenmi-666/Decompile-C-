import re, pickle, time

P = "/storage/emulated/0/Download/page_watch/"
META = pickle.load(open(P + "cs_fields.pkl", "rb"))

F = "/tmp/Assembly-CSharp.cs"
OUT = "/tmp/Assembly-CSharp.fixed.cs"
t0 = time.time()

lines = open(F, encoding="utf-8", errors="ignore").read().split("\n")

# ---- 从 metadata 推导字段偏移（8 字节对齐，从 0x10 起）----
def meta_offs(clsname):
    if clsname in META:
        out = {}
        o = 0x10
        for (fn, ti) in META[clsname]:
            sz = 8
            al = min(sz, 8)
            o = (o + al - 1) // al * al
            out[o] = fn
            o += sz
        return out
    return None

# ---- 扫描类块 ----
starts = []
for i, L in enumerate(lines):
    if re.search(r"\bclass\s+\w+", L):
        starts.append(i)

# ---- 为每个块收集字段表 ----
blocks = []
n_dump = 0
n_meta = 0
FLD = re.compile(r"^\s*private\s+[\w<>]+?\s+(\w+)\s*;\s*//\s*0x([0-9a-fA-F]+)\s*$")

for s in starts:
    fl = {}
    for j in range(s, min(s + 400, len(lines))):
        m = FLD.match(lines[j])
        if m:
            fl[int(m.group(2), 16)] = m.group(1)
        elif j > s and lines[j].strip() == "}":
            break

    if fl:
        n_dump += 1
    else:
        # 从 dump 没字段 -> 用 metadata 补
        cm = re.search(r"\bclass\s+(\w+)", lines[s])
        if cm:
            fl = meta_offs(cm.group(1))
            if fl:
                n_meta += 1

    # 找类块结束
    depth = 0
    started = False
    e = s
    for j in range(s, min(s + 600, len(lines))):
        L = lines[j]
        if "{" in L:
            started = True
            depth += L.count("{") - L.count("}")
        elif L.strip() == "}":
            depth -= 1
            if started and depth <= 0:
                e = j
                break
    blocks.append((s, e, fl))

print("类块 %d | dump字段 %d | meta补 %d | %.1fs"
      % (len(blocks), n_dump, n_meta, time.time() - t0), flush=True)

# ---- 替换 m_Slot ----
SLOT = re.compile(r"\bm_Slot([0-9A-F]+)")
out_lines = list(lines)
rep = 0
n_proc = 0

for (s, e, fl) in blocks:
    if not fl:
        continue
    block_txt = "\n".join(out_lines[s:e + 1])
    if not SLOT.search(block_txt):
        continue
    keys = sorted(fl.keys())
    cnt = 0

    def sub(mo, keys=keys, fl=fl, cnt=cnt):
        off = int(mo.group(1), 16)
        best = None
        bd = 1 << 30
        for k in keys:
            d = abs(k - off)
            if d < bd:
                bd = d
                best = k
        if best is not None:
            global rep
            rep += 1
            return fl[best]
        return mo.group(0)

    for j in range(s, e + 1):
        out_lines[j] = SLOT.sub(sub, out_lines[j])
    n_proc += 1

txt = "\n".join(out_lines)
open(OUT, "w", encoding="utf-8", newline="").write(txt)
rem = len(SLOT.findall(txt))
print("处理 %d 块 | 替换 %d 处 | 剩余 %d 处 | %.1fs"
      % (n_proc, rep, rem, time.time() - t0), flush=True)
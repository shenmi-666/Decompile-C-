import re, io, sys, time, pickle

P = "/storage/emulated/0/Download/page_watch/"
META = pickle.load(open(P + "cs_fields.pkl", "rb"))   # 类名 -> [(fname, typeIdx)]

def meta_offs(cls_decl):
    """从 metadata 字段名，按声明序推导偏移（自然对齐，起始 0x10）"""
    base = cls_decl
    for k in (cls_decl,):
        if k in META:
            fs = META[k]
            out = {}
            o = 0x10
            for (fn, ti) in fs:
                sz = 8
                al = min(sz, 8)
                o = (o + al - 1) // al * al
                out[o] = fn
                o += sz
            return out
    return None

F = "/tmp/Assembly-CSharp.cs"
OUT = "/tmp/Assembly-CSharp.out.cs"
t0 = time.time()

src = open(F, encoding="utf-8", errors="ignore").read()
lines = src.split("\n")

# 先扫出每个类的字段表：class 声明行 -> 字段行 { off: name }
# 类块从 "public ... class X" 开始，到匹配的 "}"（同层级）
class_starts = []
for i, L in enumerate(lines):
    m = re.search(r"\bclass\s+(\w+)", L)
    if m:
        class_starts.append(i)

# 字段行格式：    private object NAME; // 0xNN
FLD = re.compile(r"^\s*private\s+[\w<>]+?\s+(\w+)\s*;\s*//\s*0x([0-9a-fA-F]+)\s*$", re.M)

# 为每个类找字段表
def fields_of_block(start_idx):
    fl = {}
    depth = 0
    j = start_idx
    for j in range(start_idx, min(start_idx + 400, len(lines))):
        L = lines[j]
        for m in re.finditer(r"^\s*private\s+[\w<>]+?\s+(\w+)\s*;\s*//\s*0x([0-9a-fA-F]+)\s*$", L):
            off = int(m.group(2), 16)
            fl[off] = m.group(1)
        if j > start_idx and L.strip() == "}":
            break
    return fl

# 分块：把文件切成类块
blocks = []   # (start, end, fldmap)
nf = 0
nmeta = 0
for s in class_starts:
    fl = fields_of_block(s)
    fl_from_dump = bool(fl)
    if fl:
        nf += 1
    # 找结束：从 s 往下，匹配到 class 声明层级的 "}"
    depth = 0
    started = False
    e = s
    for j in range(s, min(s + 600, len(lines))):
        L = lines[j]
        o = L.count("{"); c = L.count("}")
        if "{" in L:
            started = True
            depth += o - c
        elif L.strip() == "}":
            depth -= 1
            if started and depth <= 0:
                e = j
                break
    if not fl:
        # dump 没有字段表 -> 用 metadata 真名补
        clsm = re.search(r"class\s+(\w+)", lines[s])
        if clsm:
            fl = meta_offs(clsm.group(1)) or meta_offs(lines[s])
    if fl and not fl_from_dump:
        nmeta += 1
    blocks.append((s, e, fl))

print("类块 %d，dump带字段 %d，meta补 %d，耗时 %.1fs" % (len(blocks), nf, nmeta, time.time() - t0), flush=True)

# 对每个块做 m_Slot 替换
SLOT = re.compile(r"\bm_Slot([0-9A-F]+)")
done = 0
rep = 0
out_lines = list(lines)
for (s, e, fl) in blocks:
    if not fl:
        continue
    if not SLOT.search("\n".join(out_lines[s:e+1])):
        continue
    keys = sorted(fl.keys())
    def sub(mo):
        global rep
        off = int(mo.group(1), 16)
        # 就近字段
        b = None; bd = 1 << 30
        for k in keys:
            d = abs(k - off)
            if d < bd:
                bd = d; b = k
        if b is not None:
            rep += 1
            return fl[b]
        return mo.group(0)
    for j in range(s, e + 1):
        out_lines[j] = SLOT.sub(sub, out_lines[j])
    done += 1

txt = "\n".join(out_lines)
open(OUT, "w", encoding="utf-8", newline="").write(txt)
rem = SLOT.findall(txt)
print("处理 %d 个块，替换 %d 处，剩余 m_Slot %d 处，耗时 %.1fs"
      % (done, rep, len(rem), time.time() - t0), flush=True)
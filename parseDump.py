import re, pickle, json
P = "/storage/emulated/0/Download/page_watch/"
lines = open(P + "ref_dump.cs", encoding="utf-8", errors="ignore").read().split("\n")

cur_dll = ""; cur_ns = ""
depth = 0
classes = []
cur = None
FR = re.compile(r"^(?:(?:public|private|protected|internal|static|readonly|const|volatile)\s+)*"
                r"([A-Za-z_][\w.<>`\[\]]*)\s+([A-Za-z_<>`][\w.<>`\[\]]*);\s*//\s*0x([0-9a-fA-F]+)\s*$")
MR = re.compile(r"^(?:(?:public|private|protected|internal|static|virtual|abstract|sealed|override|new|extern)\s+)*"
                r"([A-Za-z_][\w.<>`\[\]]*)\s+([A-Za-z_<>.`][\w.<>`]*)\s*\(([^)]*)\)\s*\{\s*\}\s*$")

for L in lines:
    s = L.strip()
    if s.startswith("// Dll :"):
        cur_dll = s[9:].strip(); depth = 0; cur = None; continue
    if s.startswith("// Namespace:"):
        cur_ns = s[13:].strip(); continue          # 关键修复：不带尾随空格
    if s.startswith("//"):
        continue
    if not s:
        continue
    if s == "{":
        depth += 1; continue
    if s == "}":
        depth -= 1
        if depth <= 0: cur = None
        continue
    if depth == 0:
        m = re.search(r"\bclass\s+(.+)$", s)
        if m:
            cur = {"dll": cur_dll, "ns": cur_ns, "decl": m.group(1).strip(),
                   "mods": s[:s.index("class")].strip(),
                   "fields": [], "methods": []}
            classes.append(cur)
        continue
    if cur is None:
        continue
    mf = FR.match(s)
    if mf:
        cur["fields"].append([mf.group(2), mf.group(1), int(mf.group(3), 16)])
        continue
    mm = MR.match(s)
    if mm:
        cur["methods"].append([mm.group(2), mm.group(1), mm.group(3).strip()])
        continue

print("类:", len(classes))
print("字段:", sum(len(c["fields"]) for c in classes))
print("方法:", sum(len(c["methods"]) for c in classes))
pickle.dump(classes, open(P + "dump_full.pkl", "wb"))
print("saved dump_full.pkl")

# 验证目标类
for c in classes:
    if c["decl"].startswith("FracturedChunkSimulateData"):
        print("\n%s | ns=%r | dll=%s | mods=%r" % (c["decl"], c["ns"], c["dll"], c["mods"]))
        for f in c["fields"]:
            print("   %-8s %-30s 0x%x" % (f[1], f[0], f[2]))
        for m in c["methods"]:
            print("   M %-8s %s(%s)" % (m[1], m[0], m[2]))
        break
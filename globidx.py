import pickle, re

P = "/storage/emulated/0/Download/page_watch/"
CMETH = pickle.load(open(P + "cls_meth.pkl", "rb"))
DUMP = pickle.load(open(P + "dump_full.pkl", "rb"))

# 建全局索引：方法名 -> [(类名, code, pcount)]
G = {}
for cls, mlist in CMETH.items():
    for (mn, ca, pc, row) in mlist:
        G.setdefault(mn, []).append((cls, ca, pc))

print("全局方法名索引: %d 个名字, 共 %d 条" % (len(G), sum(len(v) for v in G.values())))

# 测试：dump 里的方法，有多少能在全局索引里找到
tot = 0
hit_pc = 0     # 方法名+参数个数匹配
hit_nm = 0     # 只方法名匹配
miss = 0
samples_miss = []

for c in DUMP:
    if c["dll"] != "Assembly-CSharp.dll":
        continue
    cls_dump = c["decl"].split(" : ")[0].strip()
    # 去掉泛型
    cls_short = re.sub(r"`\d+$", "", cls_dump)
    for (mname, mret, mpar) in c["methods"]:
        ps = [x for x in (mpar or "").split(",") if x.strip()]
        nparam = len(ps)
        tot += 1
        cand = G.get(mname)
        if not cand:
            miss += 1
            if len(samples_miss) < 5:
                samples_miss.append((cls_short, mname, nparam))
            continue
        # 尝试参数个数匹配（任意类）
        found = False
        for (cl, ca, pc) in cand:
            if ca and pc == nparam:
                found = True
                break
        if found:
            hit_pc += 1
        else:
            # 只方法名匹配
            hit_nm += 1

print("\ndump Assembly-CSharp 方法总数: %d" % tot)
print("方法名+参数个数匹配: %d (%.1f%%)" % (hit_pc, 100.0 * hit_pc / max(1, tot)))
print("只方法名匹配（参数不符）: %d (%.1f%%)" % (hit_nm, 100.0 * hit_nm / max(1, tot)))
print("完全没找到: %d (%.1f%%)" % (miss, 100.0 * miss / max(1, tot)))
print("\n没找到的样本:")
for s in samples_miss:
    print("   %s.%s 参数数=%d" % s)

pickle.dump(G, open(P + "glob_meth.pkl", "wb"))
print("\nsaved glob_meth.pkl")
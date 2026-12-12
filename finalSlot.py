import re, time

F = "/tmp/Assembly-CSharp.fixed.cs"
OUT = "/tmp/Assembly-CSharp.final.cs"
t0 = time.time()

txt = open(F, encoding="utf-8", errors="ignore").read()

# 剩余的 m_Slot 都在无字段表的类里，换成 f_XXX
SLOT = re.compile(r"\bm_SlotN?([0-9A-F]+)")
cnt = 0
def sub(m):
    global cnt
    cnt += 1
    return "f_" + m.group(1)

txt = SLOT.sub(sub, txt)
open(OUT, "w", encoding="utf-8", newline="").write(txt)

rem = SLOT.findall(txt)
print("替换 %d 处 m_Slot -> f_XXX | 剩余 %d | %.1fs" % (cnt, len(rem), time.time() - t0))
print("文件: %s" % OUT)
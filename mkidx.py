import pickle
P="/storage/emulated/0/Download/page_watch/"
rows=pickle.load(open(P+"td_rows.pkl","rb"))
M=pickle.load(open(P+"mdef.pkl","rb"))
C=pickle.load(open(P+"mpt.pkl","rb"))
print("rows",len(rows),"mdef",len(M),"code",len(C))
idx={}
n=0
for i,m in enumerate(M):
    d=m["decl"]
    nm=rows.get(d)
    if not nm: continue
    ca=C[i] if i<len(C) else None
    idx.setdefault(nm,[]).append((m["name"],ca,m["pcount"],m["row"]))
    n+=1
print("建立索引方法数",n,"类数",len(idx))
pickle.dump(idx,open(P+"cls_meth.pkl","wb"))
print("saved cls_meth.pkl")
if "FracturedChunkSimulateData" in idx:
    for x in idx["FracturedChunkSimulateData"]: print("  ",x[0],"pc=",x[2],"code=",hex(x[1]) if x[1] else None)

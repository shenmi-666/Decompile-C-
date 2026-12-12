# ARM64 → C# 反编译流水线（il2cpp / Unity）

针对 Unity il2cpp（ARM64）进程，把 dump 里的类声明照抄，再给每个方法体填真实 C# 代码。

## 文件职责

| 文件 | 来源 | 作用 |
|---|---|---|
| `_dec_head.py` | **原有引擎** | 核心反编译器。ARM64 反汇编 + 数据流分析 + 表达式重建。 |
| `parseDump.py` | 新增 | 解析 il2cpp dump 的 `.cs`，输出 `dump_full.pkl`（类/字段/方法/偏移/类型）。 |
| `mkidx.py` | 新增 | 建 `cls_meth.pkl`：类名 → [(方法名, code 地址, 参数个数, row)]。 |
| `globidx.py` | 新增 | 建 `glob_meth.pkl`：方法名 → [(类名, code, pcount)]，全局兜底索引。 |
| `genFinal.py` | 新增 | 生成器。照抄 dump 声明，方法体调 `_dec_head` 出 C#。 |
| `fixSlot.py` | 新增 | 后处理：`m_SlotXXX` → 按类块字段表就近替换成真名。 |
| `fixSlot2.py` | 新增 | 后处理：dump 无字段表的类，用 metadata 字段名按声明序推导偏移。 |
| `finalSlot.py` | 新增 | 后处理：残余占位符 → `f_XXX`。 |

## 使用 `_dec_head.py`（最小调用）

```python
import importlib.util, io, contextlib

spec = importlib.util.spec_from_file_location("dh", "_dec_head.py")
dh = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()):
    spec.loader.exec_module(dh)

# g: 方法表，code 是进程内 VA
g = {"methods": {("SomeMethod", 0, 0): {"name": "SomeMethod", "code": 0x6e80e9323c}}}

# D(g, is_static, pnames, is_void, extra_fields, mnames, decl, rmap, cname)
#   rmap = {偏移: 字段名}  —— 用于把 ldr x8,[x0,#0x10] 翻译成 this.myField
d = dh.D(g, False, ["arg0"], False, None, [], "ClassName", {0x10: "hp", 0x18: "mp"}, "ClassName")
body_lines, local_vars = d.run(0x6e80e9323c)
```

### 接口

- `dh.disasm(code, size)` → `[(addr, mnemonic, operands)]`，带 `_DIS_CACHE`
- `dh.msize(code)` → 方法机器码长度，带 `_MS_CACHE`
- `dh.CS` → code 地址可读开关
- `dh.sid(name)` → 标识符清洗（**对 `<>c` 类名可能死循环，生成器改用纯正则 `ident()`**）
- `dh.D(...).run(code)` → `(body_lines, local_vars)`
- `dh.GLOBAL_OFFS` → 跨类链式访问解析用的全局偏移表

## 数据依赖

`genFinal.py` 依赖以下 pickle（需先用真实进程内存 + metadata 生成）：

- `dump_full.pkl` — dump 解析结果
- `td_rows.pkl` — TypeDef row → 类名（64083 条）
- `mdef.pkl` — MethodDefinition（516944 条）
- `mpt.pkl` — 方法 code 地址（469030 个）
- `ref_fieldmap2.pkl` — 类 → {偏移: (字段名, 类型)}

## 运行纪律（低 CPU，手机上跑）

```bash
nice -n 19 taskset -c 3 nohup python3 genFinal.py > /tmp/gen.log 2>&1 &
```

- 单核 + nice 19
- 输出写 `/tmp`（`/sdcard` 是 FUSE，写入极慢）
- 每类 `FP.flush()`，防进程被杀留下 NUL 空洞
- `genFinal.py 34550` 支持断点续跑（argv[1] = SKIP 类序号）

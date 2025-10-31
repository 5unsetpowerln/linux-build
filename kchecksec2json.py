#!/usr/bin/env python3
# to_opts_json.py
# Usage:
#   python3 to_opts_json.py /path/to/kchecksec.txt > opts.json
#
# 生成する JSON のキー（例）:
#   - "Allocator": "SLUB" | "SLAB" | "SLOB"
#   - "CONFIG_RANDOMIZE_BASE", "CONFIG_FG_KASLR", "CONFIG_MODULE_FG_KASLR",
#     "CONFIG_PAGE_TABLE_ISOLATION", "CONFIG_SLAB_FREELIST_HARDENED", "CONFIG_SLAB_VIRTUAL",
#     "SELinux","SMACK","AppArmor","TOMOYO","Yama","Integrity","IMA","EVM","LoadPin","SafeSetID",
#     "Lockdown","BPF_LSM","Landlock","BPF_SYSCALL","USERFAULTFD","KEXEC","KEXEC_FILE",
#     "CONFIG_KALLSYMS_ALL","CONFIG_IKCONFIG","RANDSTRUCT","STATIC_USERMODEHELPER",
#     "STACKPROTECTOR","HARDENED_USERCOPY","FUSE_FS","SMEP","SMAP","CET"
#
# 備考:
#   - レポート上の "BPF" は JSON では "BPF_LSM" に正規化します
#   - レポート上の "CONFIG_RANDSTRUCT" は JSON では "RANDSTRUCT" に正規化します
#   - 「Syscall unsupported」「Unsupported」「Disabled」は False、「Enabled」は True と解釈します
import sys, re, json

if len(sys.argv) != 2:
    print("Usage: to_opts_json.py /path/to/kchecksec.txt", file=sys.stderr)
    sys.exit(1)

text = open(sys.argv[1], "r", encoding="utf-8", errors="ignore").read()


def status_to_bool(s: str) -> bool:
    s = s.strip().lower()
    return "enabled" in s


out = {}

# 1) Allocator
m = re.search(r"^Allocator\s*:\s*(\S+)", text, re.M)
if m:
    out["Allocator"] = m.group(1).strip()

# 2) Memory settings (CONFIG_... with optional parens)
for name, status in re.findall(
    r"^(CONFIG_[A-Z0-9_]+)\s*(?:\([^)]*\))?\s*:\s*([^\n]+)", text, re.M
):
    key = name.strip()
    # 正規化: CONFIG_RANDSTRUCT -> RANDSTRUCT（apply側で依存展開）
    if key == "CONFIG_RANDSTRUCT":
        key = "RANDSTRUCT"
    out[key] = status_to_bool(status)

# 3) Security Modules（ラベル名を JSON 用キーにマップ）
sec_map = {
    "SELinux": "SELinux",
    "SMACK": "SMACK",
    "AppArmor": "AppArmor",
    "TOMOYO": "TOMOYO",
    "Yama (ptrace_scope)": "Yama",
    "Integrity (IMA/EVM)": "Integrity",
    "LoadPin": "LoadPin",
    "SafeSetID": "SafeSetID",
    "Lockdown": "Lockdown",
    "BPF": "BPF_LSM",
    "Landlock": "Landlock",
    # IMA と EVM が単独見出しで出る場合にも対応
    "IMA": "IMA",
    "EVM": "EVM",
}
for label, status in re.findall(
    r"^(SELinux|SMACK|AppArmor|TOMOYO|Yama \(ptrace_scope\)|Integrity \(IMA/EVM\)|LoadPin|SafeSetID|Lockdown|BPF|Landlock|IMA|EVM)\s*:\s*([^\n]+)",
    text,
    re.M,
):
    key = sec_map[label]
    out[key] = status_to_bool(status)

# 4) 危険システムコール系
#    vm.unprivileged_userfaultfd -> USERFAULTFD
m = re.search(r"^vm\.unprivileged_userfaultfd\s*:\s*([^\n]+)", text, re.M)
if m:
    out["USERFAULTFD"] = status_to_bool(m.group(1))
#    kernel.unprivileged_bpf_disabled -> BPF_SYSCALL（有効なら True / 無効なら False）
m = re.search(r"^kernel\.unprivileged_bpf_disabled\s*:\s*([^\n]+)", text, re.M)
if m:
    out["BPF_SYSCALL"] = status_to_bool(m.group(1))
#    kexec load/file load -> KEXEC / KEXEC_FILE
m = re.search(r"^kernel\.kexec_load_disabled\s*:\s*([^\n]+)", text, re.M)
if m:
    val = status_to_bool(m.group(1))
    out["KEXEC"] = val
    out["KEXEC_FILE"] = val

# 5) その他の CONFIG_* が “Other” に出てくるもの
other_keys = [
    "CONFIG_KALLSYMS_ALL",
    "CONFIG_IKCONFIG",
    "CONFIG_STATIC_USERMODEHELPER",
    "CONFIG_STACKPROTECTOR",
    "CONFIG_HARDENED_USERCOPY",
    "CONFIG_FUSE_FS",
]
for key in other_keys:
    m = re.search(rf"^{re.escape(key)}\s*:\s*([^\n]+)", text, re.M)
    if m:
        out[
            key if key != "CONFIG_STATIC_USERMODEHELPER" else "STATIC_USERMODEHELPER"
        ] = status_to_bool(m.group(1))

# 6) Register settings から CPU 機能（SMEP/SMAP/CET）を抽出
for label, status in re.findall(
    r"^(SMEP|SMAP|CET)\s*\([^)]+\)\s*:\s*([^\n]+)", text, re.M
):
    out[label] = status_to_bool(status)

# 7) 可能なら SLAB_VIRTUAL も拾う（Memory/Allocator 節に出ることがある）
m = re.search(r"^CONFIG_SLAB_VIRTUAL\s*:\s*([^\n]+)", text, re.M)
if m:
    out["CONFIG_SLAB_VIRTUAL"] = status_to_bool(m.group(1))

extra = {
    # BusyBox/initramfs 最小
    "CONFIG_BLK_DEV_INITRD": True,
    "CONFIG_DEVTMPFS": True,
    "CONFIG_DEVTMPFS_MOUNT": True,
    "CONFIG_BINFMT_ELF": True,
    "CONFIG_BINFMT_SCRIPT": True,
    # デバッグ情報入り vmlinux
    "CONFIG_DEBUG_INFO": True,
    "CONFIG_GDB_SCRIPTS": True,
    "CONFIG_KALLSYMS": True,
    "CONFIG_DEBUG_INFO_DWARF5": True,  # 旧版では無視されても可
    "CONFIG_DEBUG_INFO_NONE": False,
    "CONFIG_DEBUG_INFO_REDUCED": False,
    "CONFIG_DEBUG_INFO_SPLIT": False,
    "CONFIG_DEBUG_INFO_COMPRESSED": False,
}
out.update(extra)

# 8) JSON 出力（キー順を安定化）
print(
    json.dumps(
        dict(sorted(out.items(), key=lambda kv: kv[0])), indent=2, ensure_ascii=False
    )
)

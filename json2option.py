#!/usr/bin/env python3
# apply_kernel_config_from_json.py
# Usage:
#   python3 apply_kernel_config_from_json.py /path/to/linux /path/to/opts.json [--build] [--force-debug]
#
# 1) /path/to/linux はカーネルソースのルート (./scripts/config が存在)
# 2) /path/to/opts.json はあなたが作成する JSON (例を下に記載)
# 3) --build を付けると vmlinux までビルドします
# 4) --force-debug を付けると常に行番号付きDWARF情報を有効化します
#
# 例の JSON（キー名は下の MAPPING 定義と一致させてください）:
# {
#   "Allocator": "SLUB",
#   "CONFIG_RANDOMIZE_BASE": false,
#   "CONFIG_PAGE_TABLE_ISOLATION": true,
#   "CONFIG_SLAB_FREELIST_HARDENED": false,
#   "SELinux": false,
#   "AppArmor": false,
#   "SMEP": true,
#   "SMAP": true,
#   "CET": false,
#   "BPF_SYSCALL": false,
#   "USERFAULTFD": false,
#   "KEXEC": false,
#   "KEXEC_FILE": false,
#   "CONFIG_KALLSYMS_ALL": false,
#   "CONFIG_IKCONFIG": false,
#   "RANDSTRUCT": false,
#   "STATIC_USERMODEHELPER": true,
#   "STACKPROTECTOR": true,
#   "HARDENED_USERCOPY": true,
#   "FUSE_FS": false,
#   "Landlock": false,
#   "Yama": false,
#   "LoadPin": false,
#   "Integrity": false,
#   "IMA": false,
#   "EVM": false,
#   "BPF_LSM": false,
#   "TOMOYO": false,
#   "SMACK": false
# }
import json, os, sys, subprocess, shutil

def die(msg, code=1):
    print(msg, file=sys.stderr); sys.exit(code)

def run(cmd, check=True):
    return subprocess.run(cmd, check=check)

def cfg(args):
    run(["./scripts/config", *args], check=False)  # 依存関係は olddefconfig で解決

def enable(sym_candidates):
    if isinstance(sym_candidates, str):
        sym_candidates = [sym_candidates]
    for s in sym_candidates:
        if s:
            cfg(["--enable", s])

def disable(sym_candidates):
    if isinstance(sym_candidates, str):
        sym_candidates = [sym_candidates]
    for s in sym_candidates:
        if s:
            cfg(["--disable", s])

def set_tristate(sym, val: bool):
    (enable if val else disable)(sym)

# JSONキー → Kconfigシンボル（または候補リスト）の対応
MAPPING = {
    # メモリ/ランダム化
    "CONFIG_RANDOMIZE_BASE": "CONFIG_RANDOMIZE_BASE",
    "CONFIG_FG_KASLR": "CONFIG_FG_KASLR",
    "CONFIG_MODULE_FG_KASLR": "CONFIG_MODULE_FG_KASLR",
    "CONFIG_PAGE_TABLE_ISOLATION": "CONFIG_PAGE_TABLE_ISOLATION",

    # アロケータ（特別処理: 下の handle_allocator 参照）
    # "Allocator": "SLUB" | "SLAB" | "SLOB"

    # スラブ関連強化
    "CONFIG_SLAB_FREELIST_HARDENED": "CONFIG_SLAB_FREELIST_HARDENED",
    "CONFIG_SLAB_VIRTUAL": "CONFIG_SLAB_VIRTUAL",

    # セキュリティLSM
    "SELinux": "CONFIG_SECURITY_SELINUX",
    "SMACK": "CONFIG_SECURITY_SMACK",
    "AppArmor": "CONFIG_SECURITY_APPARMOR",
    "TOMOYO": "CONFIG_SECURITY_TOMOYO",
    "Yama": "CONFIG_SECURITY_YAMA",
    "Integrity": "CONFIG_INTEGRITY",
    "IMA": "CONFIG_IMA",
    "EVM": "CONFIG_EVM",
    "LoadPin": "CONFIG_SECURITY_LOADPIN",
    "SafeSetID": "CONFIG_SECURITY_SAFESETID",
    "Lockdown": "CONFIG_SECURITY_LOCKDOWN_LSM",  # LSMとしての有効/無効

    # BPFまわり
    "BPF_LSM": "CONFIG_BPF_LSM",          # BPF LSM
    "BPF_SYSCALL": "CONFIG_BPF_SYSCALL",  # bpf(2) 自体

    # 危険シスコール群
    "USERFAULTFD": "CONFIG_USERFAULTFD",
    "KEXEC": "CONFIG_KEXEC",
    "KEXEC_FILE": "CONFIG_KEXEC_FILE",

    # その他
    "CONFIG_KALLSYMS_ALL": "CONFIG_KALLSYMS_ALL",
    "CONFIG_IKCONFIG": "CONFIG_IKCONFIG",
    "RANDSTRUCT": ["CONFIG_GCC_PLUGINS", "CONFIG_GCC_PLUGIN_RANDSTRUCT"],
    "STATIC_USERMODEHELPER": "CONFIG_STATIC_USERMODEHELPER",
    "STACKPROTECTOR": None,  # 特別処理
    "HARDENED_USERCOPY": "CONFIG_HARDENED_USERCOPY",
    "FUSE_FS": "CONFIG_FUSE_FS",

    # CPU機能系（可能ならビルド時有効化）
    "SMEP": "CONFIG_X86_SMEP",
    "SMAP": "CONFIG_X86_SMAP",
    "CET": ["CONFIG_X86_SHADOW_STACK", "CONFIG_SHADOW_STACK"],  # カーネル版数差異を吸収
}

NON_CONFIGURABLE = {
    # レポートには出るがビルドオプションではない（実行時/アーキ依存）
    "Write Protection",     # CR0.WP（ランタイム）
    "PAE",                  # x86_64では前提
    "RWX kernel page",      # 実行時検出系
    "KADR (kallsyms)", "KADR (dmesg)", "vm.mmap_min_addr",
    "Supported system call", "Kernel base (heuristic)", "Kernel cmdline"
}

def handle_allocator(val):
    # "Allocator": "SLUB" | "SLAB" | "SLOB"
    if not isinstance(val, str):
        return
    v = val.strip().upper()
    if v == "SLUB":
        enable("CONFIG_SLUB"); disable(["CONFIG_SLAB","CONFIG_SLOB","CONFIG_SLUB_TINY"])
    elif v == "SLAB":
        enable("CONFIG_SLAB"); disable(["CONFIG_SLUB","CONFIG_SLOB"])
    elif v == "SLOB":
        enable("CONFIG_SLOB"); disable(["CONFIG_SLAB","CONFIG_SLUB"])
    # それ以外は無視

def handle_stackprotector(val_bool):
    # true: STRONG、false: 完全無効化
    if val_bool:
        enable(["CONFIG_STACKPROTECTOR","CONFIG_STACKPROTECTOR_STRONG"])
    else:
        disable(["CONFIG_STACKPROTECTOR","CONFIG_STACKPROTECTOR_STRONG","CONFIG_STACKPROTECTOR_REGULAR"])

def force_debug():
    enable(["CONFIG_DEBUG_INFO","CONFIG_GDB_SCRIPTS","CONFIG_KALLSYMS"])
    disable(["CONFIG_DEBUG_INFO_NONE","CONFIG_DEBUG_INFO_REDUCED","CONFIG_DEBUG_INFO_SPLIT"])
    # DWARF5 は版差があるため存在すれば有効化
    enable("CONFIG_DEBUG_INFO_DWARF5")

def main():
    if len(sys.argv) < 3:
        die("Usage: apply_kernel_config_from_json.py /path/to/linux /path/to/opts.json [--build] [--force-debug]")

    linux, opts = sys.argv[1], sys.argv[2]
    do_build = "--build" in sys.argv[3:]
    do_force_debug = "--force-debug" in sys.argv[3:]

    if not os.path.isdir(linux):
        die(f"linux dir not found: {linux}")
    if not os.path.isfile(opts):
        die(f"json not found: {opts}")
    if not os.path.isfile(os.path.join(linux, "scripts", "config")):
        die("scripts/config not found. Provide a proper kernel source tree.")

    with open(opts, "r", encoding="utf-8") as f:
        data = json.load(f)

    os.chdir(linux)

    # .config が無ければ defconfig を初期化
    if not os.path.isfile(".config"):
        run(["make", "defconfig"])

    # 1) アロケータ
    if "Allocator" in data:
        handle_allocator(data["Allocator"])

    # 2) 一般ブール/列挙の適用
    for k, v in data.items():
        if k == "Allocator":
            continue
        if k in NON_CONFIGURABLE:
            continue
        if k == "STACKPROTECTOR":
            handle_stackprotector(bool(v))
            continue
        sym = MAPPING.get(k, None)
        if sym is None:
            # 未対応キーだが "CONFIG_..." 形式ならそのまま解釈
            if k.startswith("CONFIG_"):
                set_tristate(k, bool(v))
            else:
                # 無視（静かにスキップ）
                pass
            continue
        # sym がリストの場合は依存も含めて逐次適用
        set_tristate(sym, bool(v))

    # 3) 強制デバッグ（任意）
    if do_force_debug:
        force_debug()

    # 4) 依存解決
    run(["make", "olddefconfig"])

    # 5) ビルド（任意）
    if do_build:
        run(["make", f"-j{os.cpu_count() or 1}", "vmlinux"])
        print(f"vmlinux => {os.path.join(os.getcwd(), 'vmlinux')}")
    else:
        print(".config updated")

if __name__ == "__main__":
    main()


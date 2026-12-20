import hashlib
import math
import struct
from collections import Counter
from pathlib import Path

import pefile
import unicorn
from unicorn import x86_const as uc_x86

PAGE = 0x1000
WIN32_SYSTEM_DIR = Path(r"C:\Windows\System32")

GPR_LIST = [
    ("rax", uc_x86.UC_X86_REG_RAX), ("rcx", uc_x86.UC_X86_REG_RCX),
    ("rdx", uc_x86.UC_X86_REG_RDX), ("rbx", uc_x86.UC_X86_REG_RBX),
    ("rsp", uc_x86.UC_X86_REG_RSP), ("rbp", uc_x86.UC_X86_REG_RBP),
    ("rsi", uc_x86.UC_X86_REG_RSI), ("rdi", uc_x86.UC_X86_REG_RDI),
    ("r8",  uc_x86.UC_X86_REG_R8),  ("r9",  uc_x86.UC_X86_REG_R9),
    ("r10", uc_x86.UC_X86_REG_R10), ("r11", uc_x86.UC_X86_REG_R11),
    ("r12", uc_x86.UC_X86_REG_R12), ("r13", uc_x86.UC_X86_REG_R13),
    ("r14", uc_x86.UC_X86_REG_R14), ("r15", uc_x86.UC_X86_REG_R15),
]
GPR_ORDER = tuple(rc for _, rc in GPR_LIST)

_DLL_CANON = {
    "kernel32.dll": "KERNEL32.dll",
    "kernelbase.dll": "KERNELBASE.dll",
    "ntdll.dll": "ntdll.dll",
    "bcrypt.dll": "bcrypt.dll",
    "advapi32.dll": "ADVAPI32.dll",
    "user32.dll": "USER32.dll",
    "ucrtbase.dll": "ucrtbase.dll",
    "msvcrt.dll": "msvcrt.dll",
    "ws2_32.dll": "WS2_32.dll",
    "ole32.dll": "ole32.dll",
    "oleaut32.dll": "OLEAUT32.dll",
    "combase.dll": "combase.dll",
    "sechost.dll": "sechost.dll",
    "crypt32.dll": "CRYPT32.dll",
    "wintrust.dll": "WINTRUST.dll",
    "winhttp.dll": "WINHTTP.dll",
    "iphlpapi.dll": "IPHLPAPI.DLL",
    "ncrypt.dll": "ncrypt.dll",
    "msvcp140.dll": "MSVCP140.dll",
    "vcruntime140.dll": "VCRUNTIME140.dll",
    "vcruntime140_1.dll": "VCRUNTIME140_1.dll",
    "shell32.dll": "SHELL32.dll",
    "shlwapi.dll": "SHLWAPI.dll",
    "gdi32.dll": "GDI32.dll",
    "rpcrt4.dll": "RPCRT4.dll",
}

_APISET_CACHE = None


def load_apiset_schema():
    global _APISET_CACHE
    if _APISET_CACHE is not None:
        return _APISET_CACHE

    raw_bytes = b""
    exact_map: dict[str, str] = {}
    prefix_map: dict[str, str] = {}

    schema_path = WIN32_SYSTEM_DIR / "apisetschema.dll"
    if schema_path.is_file():
        try:
            pe = pefile.PE(data=schema_path.read_bytes(), fast_load=True)
            sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".apiset"), None)
            if sec is not None:
                raw_bytes = bytes(sec.get_data())
                if len(raw_bytes) >= 28:
                    ver, _, _, count, entry_off, _, _ = struct.unpack_from("<7I", raw_bytes, 0)
                    if ver == 6:
                        for i in range(count):
                            off = entry_off + i * 24
                            if off + 24 > len(raw_bytes):
                                break
                            _, name_off, name_len, _, val_off, val_cnt = struct.unpack_from("<6I", raw_bytes, off)
                            api_name = raw_bytes[name_off:name_off + name_len].decode("utf-16le", errors="replace").lower()
                            host_dll = ""
                            for j in range(val_cnt):
                                voff = val_off + j * 20
                                if voff + 20 > len(raw_bytes):
                                    break
                                _, _, _, vval_off, vval_len = struct.unpack_from("<5I", raw_bytes, voff)
                                cand = raw_bytes[vval_off:vval_off + vval_len].decode("utf-16le", errors="replace").lower()
                                if cand:
                                    host_dll = cand
                                    break
                            if api_name and host_dll:
                                exact_map[api_name] = host_dll
                                exact_map[api_name + ".dll"] = host_dll
                                if "-" in api_name:
                                    prefix = api_name.rsplit("-", 1)[0]
                                    prefix_map.setdefault(prefix, host_dll)
            pe.close()
        except Exception:
            pass

    _APISET_CACHE = (raw_bytes, exact_map, prefix_map)
    return _APISET_CACHE


def resolve_apiset_dll(name_raw: str) -> str | None:
    nm = Path(name_raw.strip().replace("\\", "/")).name.lower()
    if not (nm.startswith("api-ms-") or nm.startswith("ext-ms-")):
        return None
    stem = nm[:-4] if nm.endswith(".dll") else nm
    _, exact_map, prefix_map = load_apiset_schema()
    hit = exact_map.get(nm) or exact_map.get(stem)
    if hit:
        return hit
    if "-" in stem:
        hit = prefix_map.get(stem.rsplit("-", 1)[0])
        if hit:
            return hit
    if stem.startswith("api-ms-win-crt-"):
        return "ucrtbase.dll"
    if stem.startswith("api-ms-win-core-com-"):
        return "combase.dll"
    if stem.startswith(("api-ms-win-core-", "api-ms-win-security-", "api-ms-win-eventing-")):
        return "kernelbase.dll"
    return None


def align_up(v: int, a: int = PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def normalize_dll_name(raw_name: str) -> str:
    return _DLL_CANON.get(raw_name.lower(), raw_name)


def write_unicode_string(uc: unicorn.Uc, us_addr: int, buf_addr: int, text: str):
    enc = text.encode("utf-16le") + b"\x00\x00"
    uc.mem_write(buf_addr, enc)
    uc.mem_write(us_addr, struct.pack("<HHIQ", len(enc) - 2, len(enc), 0, buf_addr))


_DLL_PE_CACHE: dict[str, tuple[bytes, int, list, dict]] = {}


def _parse_system_dll_cached(dll_path: Path):
    key = str(dll_path).lower()
    cached = _DLL_PE_CACHE.get(key)
    if cached is not None:
        return cached
    pe = pefile.PE(data=dll_path.read_bytes(), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    img = bytearray(pe.get_memory_mapped_image())
    sz = align_up(max(len(img), pe.OPTIONAL_HEADER.SizeOfImage))
    if len(img) < sz:
        img.extend(b"\x00" * (sz - len(img)))
    raw_exps = []
    ssn_map = {}
    name_low = dll_path.name.lower()
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            rva = exp.address
            fwd = exp.forwarder.decode("latin-1", errors="replace") if exp.forwarder else None
            nm = exp.name.decode("latin-1", errors="replace") if exp.name else None
            raw_exps.append((rva, nm, exp.ordinal, fwd))
            if name_low == "ntdll.dll" and not fwd and nm and (nm.startswith("Nt") or nm.startswith("Zw")):
                stub = img[rva:rva + 16]
                if len(stub) >= 8 and stub[:4] == b"\x4c\x8b\xd1\xb8":
                    ssn = struct.unpack("<I", stub[4:8])[0]
                    if ssn not in ssn_map or nm.startswith("Nt"):
                        ssn_map[ssn] = f"ntdll.dll!{nm}"
    pe.close()
    res = (bytes(img), sz, raw_exps, ssn_map)
    _DLL_PE_CACHE[key] = res
    return res


def load_system_dll(name: str, base_addr: int, uc: unicorn.Uc, dll_path_override: Path | None = None):
    dll_path = dll_path_override if (dll_path_override is not None and dll_path_override.is_file()) else (WIN32_SYSTEM_DIR / name)
    img_bytes, sz, raw_exps, ssn_map = _parse_system_dll_cached(dll_path)
    uc.mem_map(base_addr, sz, unicorn.UC_PROT_ALL)
    uc.mem_write(base_addr, img_bytes)

    exports = {}
    rev_exports = {}
    fwd_exports = {}
    dn_low = name.lower()

    for rva, nm, ordinal, fwd in raw_exps:
        va = base_addr + rva
        if fwd:
            exports[va] = f"{name}!FWD->{fwd}"
            if nm:
                fwd_exports[f"{dn_low}!{nm.lower()}"] = fwd
            if ordinal:
                fwd_exports[f"{dn_low}!ord_{ordinal}"] = fwd
        else:
            if nm:
                if va not in exports or nm in ("ExitProcess", "RtlUnwind", "RtlUnwindEx"):
                    exports[va] = f"{name}!{nm}"
                rev_exports[f"{dn_low}!{nm.lower()}"] = va
            if ordinal:
                if va not in exports:
                    exports[va] = f"{name}!ord_{ordinal}"
                rev_exports[f"{dn_low}!ord_{ordinal}"] = va
    return base_addr, sz, exports, dict(ssn_map), rev_exports, fwd_exports


def inspect_pe(target_path: Path, *, require_x64: bool = False) -> dict:
    raw = target_path.read_bytes()
    with pefile.PE(data=raw, fast_load=True) as pe:
        return _describe_pe(pe, target_path, raw, require_x64)


def inspect_pe64(target_path: Path) -> dict:
    """Keep PE32 files out of the x64 execution engines."""
    return inspect_pe(target_path, require_x64=True)


def _describe_pe(pe, target_path, raw, require_x64):
    mach = pe.FILE_HEADER.Machine
    magic = pe.OPTIONAL_HEADER.Magic
    if (mach, magic) == (0x14C, 0x10B):
        if require_x64:
            raise ValueError("this execution engine requires PE32+ (x64)")
        arch, pointer_size = "x86", 4
    elif (mach, magic) == (0x8664, 0x20B):
        arch, pointer_size = "x64", 8
    else:
        raise ValueError(f"unsupported PE format (machine=0x{mach:x}, magic=0x{magic:x})")

    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    img_base = pe.OPTIONAL_HEADER.ImageBase
    sec_align = pe.OPTIONAL_HEADER.SectionAlignment
    secs_info = []
    ep_sec_name = None

    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        s0 = s.VirtualAddress
        s1 = s0 + align_up(s.Misc_VirtualSize, sec_align)
        raw_slice = s.get_data() if s.SizeOfRawData else b""
        is_exec = bool(s.Characteristics & 0x20000000)
        is_write = bool(s.Characteristics & 0x80000000)
        is_ep = (s0 <= ep_rva < s1)
        if is_ep:
            ep_sec_name = nm
        secs_info.append({
            "name": nm,
            "va": s0,
            "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "chars": s.Characteristics,
            "entropy": round(shannon_entropy(raw_slice), 3),
            "rwx": f"{'R' if s.Characteristics & 0x40000000 else '-'}{'W' if is_write else '-'}{'X' if is_exec else '-'}",
            "is_ep": is_ep,
        })

    return {
        "path": str(target_path),
        "arch": arch,
        "pointer_size": pointer_size,
        "size": len(raw),
        "sha256": sha256_bytes(raw),
        "image_base": img_base,
        "ep_rva": ep_rva,
        "ep_sec": ep_sec_name,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "sections": secs_info,
    }

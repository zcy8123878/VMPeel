import ctypes
import re
import struct
from collections import deque
from pathlib import Path

import capstone
import pefile
import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import (
    GPR_LIST,
    PAGE,
    WIN32_SYSTEM_DIR,
    align_up,
    load_apiset_schema,
    load_system_dll,
    resolve_apiset_dll,
)


def parse_rel32_branch(ins_bytes: bytes, ins_addr: int):
    if len(ins_bytes) == 5 and ins_bytes[0] in (0xE8, 0xE9):
        disp = struct.unpack_from("<i", ins_bytes, 1)[0]
        return ("call" if ins_bytes[0] == 0xE8 else "jmp", ins_addr + 5 + disp, 5)
    if len(ins_bytes) == 2 and ins_bytes[0] == 0xEB:
        disp = struct.unpack_from("<b", ins_bytes, 1)[0]
        return ("jmp", ins_addr + 2 + disp, 2)
    return None


def _looks_like_vm_enter_stub(dump: bytearray, target_rva: int) -> bool:
    if target_rva < 0 or target_rva + 11 > len(dump):
        return False
    b0 = dump[target_rva]
    if b0 == 0x68 and dump[target_rva + 5] in (0xE8, 0xE9):
        return True
    if b0 == 0x9C and dump[target_rva + 1] == 0x68 and dump[target_rva + 6] in (0xE8, 0xE9):
        return True
    return False


def _startup_imports(summary, vm_sections):
    secondary = summary.get("secondary_entry")
    if not secondary or summary.get("oep"):
        return []
    slots = {}
    for event in summary.get("import_resolutions", []):
        if (event["api_count"] > secondary["api_count"]
                or int(event["section_rva"], 16) not in vm_sections):
            continue
        rva = int(event["storage_rva"], 16)
        sym = (event["dll"], event["name"])
        if slots.setdefault(rva, sym) != sym:
            # A reused scratch location is not a table entry.
            slots[rva] = None
    return list(dict.fromkeys(f"{sym[0]}!{sym[1]}" for sym in slots.values() if sym))


def analyze_iat(pe_path: Path, dump_bytes: bytes, summary: dict) -> dict:
    pe = pefile.PE(data=pe_path.read_bytes(), fast_load=True)
    img_base = int(summary["runtime_image_base"], 16) if summary.get("runtime_image_base") else pe.OPTIONAL_HEADER.ImageBase
    img_size = align_up(pe.OPTIONAL_HEADER.SizeOfImage)
    sec_align = pe.OPTIONAL_HEADER.SectionAlignment
    dump = bytearray(dump_bytes)
    if len(dump) < img_size:
        dump.extend(b"\x00" * (img_size - len(dump)))

    code_rva0, code_rva1 = [int(x, 16) for x in summary["code_range"]]
    code_va0, code_va1 = img_base + code_rva0, img_base + code_rva1
    if summary.get("oep"):
        oep_rva = int(summary["oep"]["oep_rva"], 16)
    else:
        oep_rva = None
        code_slice = bytes(dump[code_rva0:code_rva1])
        for m in re.finditer(rb"\x48\x83\xec\x28\xe8....\x48\x83\xc4\x28\xe9....", code_slice, re.S):
            cand = code_rva0 + m.start()
            c_disp = struct.unpack_from("<i", code_slice, m.start() + 5)[0]
            j_disp = struct.unpack_from("<i", code_slice, m.start() + 14)[0]
            if code_rva0 <= cand + 9 + c_disp < code_rva1 and code_rva0 <= cand + 18 + j_disp < code_rva1:
                oep_rva = cand
                break
        if oep_rva is None:
            nz = [i for i in range(code_rva0, code_rva1) if dump[i] not in (0xCC, 0x00, 0x90)]
            oep_rva = nz[0] if nz else code_rva0

    sec_ranges = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        s0 = s.VirtualAddress
        s1 = s0 + align_up(s.Misc_VirtualSize, sec_align)
        sec_ranges.append((nm, s0, s1, bool(s.Characteristics & 0x20000000)))

    def sec_of_rva(rva: int):
        for nm, s0, s1, is_x in sec_ranges:
            if s0 <= rva < s1:
                return nm, s0, is_x
        return None, 0, False

    pdata_rfs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        if nm == ".pdata" and s.Misc_VirtualSize >= 12:
            for off in range(0, s.Misc_VirtualSize - 11, 12):
                b, e, u = struct.unpack_from("<III", dump, s.VirtualAddress + off)
                if code_rva0 <= b < e <= code_rva1 and u < img_size:
                    pdata_rfs.append((b, e, u))

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(img_base, img_size, unicorn.UC_PROT_ALL)
    uc.mem_write(img_base, bytes(dump[:img_size]))

    def is_free(base: int, sz: int) -> bool:
        end = base + sz - 1
        for rb, re_, _ in uc.mem_regions():
            if not (end < rb or base > re_):
                return False
        return True

    dll_paths_hint = summary.get("dll_paths") or {}
    sys_bases = {}
    for dn, db_hex in summary.get("dll_bases", {}).items():
        sys_bases[dn.lower()] = (dn, int(db_hex, 16))
    for dn, db in (
        ("ntdll.dll", 0x7FF800000000),
        ("kernel32.dll", 0x7FF810000000),
        ("kernelbase.dll", 0x7FF820000000),
        ("bcrypt.dll", 0x7FF830000000),
    ):
        if dn not in sys_bases:
            sys_bases[dn] = (dn, db)

    export_map, dll_meta, rev_export, fwd_export = {}, {}, {}, {}

    def map_one_dll(dn_raw: str, desired_base: int | None = None):
        dn_low = Path(dn_raw.strip().replace("\\", "/")).name.lower()
        if not dn_low:
            return
        if "." not in dn_low:
            dn_low += ".dll"
        host = resolve_apiset_dll(dn_low)
        if host:
            dn_low = host
        if dn_low in dll_meta:
            return
        hint_p = Path(dll_paths_hint[dn_low]) if dn_low in dll_paths_hint else None
        dll_p = hint_p if (hint_p is not None and hint_p.is_file()) else (WIN32_SYSTEM_DIR / dn_low)
        if not dll_p.is_file():
            return
        tmp = pefile.PE(data=dll_p.read_bytes(), fast_load=True)
        need = align_up(max(tmp.OPTIONAL_HEADER.SizeOfImage, PAGE), 0x10000)
        tmp.close()
        if desired_base is not None and is_free(desired_base, need):
            base = desired_base
        else:
            base = 0x7FF840000000
            while base + need < 0x7FFF00000000 and not is_free(base, need):
                base += 0x100000
            if base + need >= 0x7FFF00000000:
                return
        b, sz, exps, _, rev_e, fwd_e = load_system_dll(dll_p.name, base, uc, dll_path_override=dll_p)
        export_map.update(exps)
        rev_export.update(rev_e)
        fwd_export.update(fwd_e)
        dll_meta[dn_low] = (b, sz)

    for _, (dn_orig, db) in sys_bases.items():
        map_one_dll(dn_orig, db)

    for ev in summary.get("apis", []):
        dn = (ev.get("dll") or "").strip()
        if dn and dn != "<main>":
            map_one_dll(dn)

    def resolve_fwd_va(dll_name: str, proc_name: str, depth: int = 0) -> int:
        if depth > 8 or not dll_name or not proc_name:
            return 0
        dn = Path(dll_name.strip().replace("\\", "/")).name.lower()
        if "." not in dn:
            dn += ".dll"
        host = resolve_apiset_dll(dn)
        if host:
            dn = host
        if dn not in dll_meta:
            map_one_dll(dn)
        pn = proc_name.strip().lower()
        if pn.startswith("#"):
            pn = f"ord_{pn[1:]}"
        va = rev_export.get(f"{dn}!{pn}")
        if va:
            return va
        fwd = fwd_export.get(f"{dn}!{pn}")
        if fwd and "." in fwd:
            td, tf = fwd.split(".", 1)
            va = resolve_fwd_va(td + ".dll", tf, depth + 1)
            if va:
                return va
        if dn == "kernel32.dll":
            return resolve_fwd_va("kernelbase.dll", pn, depth + 1)
        if dn == "kernelbase.dll":
            return resolve_fwd_va("ntdll.dll", pn, depth + 1)
        return 0

    STACK_BASE, STACK_SIZE, RSP_TEST = 0x200000, 0x100000, 0x280000
    uc.mem_map(STACK_BASE, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)

    TEB_ADDR = 0x00007FF600000000
    while not is_free(TEB_ADDR, 0x200000):
        TEB_ADDR -= 0x01000000
    PEB_ADDR, LDR_ADDR, APISET_ADDR = TEB_ADDR + 0x10000, TEB_ADDR + 0x20000, TEB_ADDR + 0x100000
    uc.mem_map(TEB_ADDR, 0x40000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    uc.mem_write(TEB_ADDR + 0x30, struct.pack("<Q", TEB_ADDR))
    uc.mem_write(TEB_ADDR + 0x60, struct.pack("<Q", PEB_ADDR))
    uc.mem_write(PEB_ADDR + 0x10, struct.pack("<Q", img_base))
    uc.mem_write(PEB_ADDR + 0x18, struct.pack("<Q", LDR_ADDR))

    apiset_raw, _, _ = load_apiset_schema()
    if apiset_raw:
        asz = align_up(len(apiset_raw), PAGE)
        uc.mem_map(APISET_ADDR, asz, unicorn.UC_PROT_READ)
        uc.mem_write(APISET_ADDR, apiset_raw)
        uc.mem_write(PEB_ADDR + 0x68, struct.pack("<Q", APISET_ADDR))

    real_kusd = bytearray((ctypes.c_uint8 * PAGE).from_address(0x7FFE0000))
    real_kusd[0x2d4] = 0
    nt_major, nt_minor = struct.unpack_from("<II", real_kusd, 0x26C)
    nt_build = struct.unpack_from("<I", real_kusd, 0x260)[0]
    uc.mem_write(PEB_ADDR + 0x118, struct.pack("<IIHI", nt_major, nt_minor, nt_build, 2))
    if is_free(0x7FFE0000, PAGE):
        uc.mem_map(0x7FFE0000, PAGE, unicorn.UC_PROT_READ)
        uc.mem_write(0x7FFE0000, bytes(real_kusd))
    uc.reg_write(uc_x86.UC_X86_REG_GS_BASE, TEB_ADDR)

    heap_ctx = summary.get("heap_ctx") or {}
    for b_hex, raw_hex in heap_ctx.get("blocks", {}).items():
        b_va = int(b_hex, 16)
        raw_b = bytes.fromhex(raw_hex)
        pg_base = b_va & ~0xFFF
        pg_sz = align_up((b_va - pg_base) + len(raw_b), PAGE)
        if is_free(pg_base, pg_sz):
            uc.mem_map(pg_base, pg_sz, unicorn.UC_PROT_ALL)
        try:
            uc.mem_write(b_va, raw_b)
        except Exception:
            pass

    dirty_pages = set()
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, lambda u, a, addr, sz, v, ud: dirty_pages.add(addr & ~0xFFF), begin=img_base, end=img_base + img_size)

    probe_res = {}

    def on_dll_hit(u, addr, sz, ud):
        sym = export_map.get(addr)
        if not sym:
            return
        if "!FWD->" in sym:
            tgt = sym.split("!FWD->", 1)[1]
            if "." in tgt:
                td, tf = tgt.split(".", 1)
                tva = resolve_fwd_va(td + ".dll", tf)
                if tva:
                    u.reg_write(uc_x86.UC_X86_REG_RIP, tva)
                    return
        probe_res["type"] = "dll"
        probe_res["api"] = sym
        probe_res["va"] = addr
        probe_res["rsp"] = u.reg_read(uc_x86.UC_X86_REG_RSP)
        try:
            probe_res["top_ret"] = struct.unpack("<Q", u.mem_read(probe_res["rsp"], 8))[0]
        except Exception:
            probe_res["top_ret"] = 0
        probe_res["gprs"] = {n: u.reg_read(rc) for n, rc in GPR_LIST}
        u.emu_stop()

    def on_code_ret(u, addr, sz, ud):
        st_va = probe_res.get("start_va", 0)
        if addr <= st_va + 4 or addr > st_va + 12:
            return
        rsp_now = u.reg_read(uc_x86.UC_X86_REG_RSP)
        if rsp_now != RSP_TEST:
            return
        if not any(u.reg_read(rc) in export_map for nm, rc in GPR_LIST if nm != "rsp"):
            return
        probe_res["type"] = "ret_to_code"
        probe_res["ret_ip"] = addr
        probe_res["rsp"] = rsp_now
        probe_res["gprs"] = {n: u.reg_read(rc) for n, rc in GPR_LIST}
        u.emu_stop()

    def on_cpuid(u, ud):
        eax = u.reg_read(uc_x86.UC_X86_REG_RAX)
        if eax == 1:
            u.reg_write(uc_x86.UC_X86_REG_RAX, 0x000906EA)
            u.reg_write(uc_x86.UC_X86_REG_RBX, 0x00100800)
            u.reg_write(uc_x86.UC_X86_REG_RCX, 0x7FFAFBBF & ~(1 << 31))
            u.reg_write(uc_x86.UC_X86_REG_RDX, 0xBFEBFBFF)
        else:
            for reg in (uc_x86.UC_X86_REG_RAX, uc_x86.UC_X86_REG_RBX, uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX):
                u.reg_write(reg, 0)
        return True

    if dll_meta:
        dll_lo = min(db for db, _ in dll_meta.values())
        dll_hi = max(db + dsz for db, dsz in dll_meta.values())
    else:
        dll_lo, dll_hi = 0x7FF800000000, 0x7FFA00000000

    uc.hook_add(unicorn.UC_HOOK_CODE, on_dll_hit, begin=dll_lo, end=dll_hi)
    uc.hook_add(unicorn.UC_HOOK_CODE, on_code_ret, begin=code_va0, end=code_va1)
    uc.hook_add(unicorn.UC_HOOK_INSN, on_cpuid, None, 1, 0, uc_x86.UC_X86_INS_CPUID)

    CANARY_BASE = 0xCAFE00001000
    CANARY_BLOB = struct.pack("<16Q", *(CANARY_BASE + i for i in range(16)))
    ZERO_STACK = b"\x00" * 0x400
    GPR_INIT = [(rc, RSP_TEST if nm == "rsp" else (0x111100000000 + idx)) for idx, (nm, rc) in enumerate(GPR_LIST)]

    def run_probe(start_va: int):
        if dirty_pages:
            for pg in dirty_pages:
                off = pg - img_base
                if 0 <= off < img_size:
                    uc.mem_write(pg, bytes(dump[off:off + 0x1000]))
            dirty_pages.clear()
        probe_res.clear()
        probe_res["start_va"] = start_va
        uc.mem_write(RSP_TEST - 0x400, ZERO_STACK)
        uc.mem_write(RSP_TEST, CANARY_BLOB)
        for rc, val in GPR_INIT:
            uc.reg_write(rc, val)
        uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, 0x246)
        try:
            uc.emu_start(start_va, 0, count=5_000)
        except Exception as exc:
            probe_res["error"] = repr(exc)
        c0 = struct.unpack("<Q", uc.mem_read(RSP_TEST, 8))[0]
        probe_res["canary0_intact"] = (c0 == CANARY_BASE)
        return dict(probe_res)

    def probe_callsite(branch_va: int, ins_len: int, mnemonic: str, site_bytes: set[int]):
        def valid_next(slot_start: int, ret_ip: int) -> bool:
            return code_va0 <= ret_ip <= code_va1 and 5 <= (ret_ip - slot_start) <= 12

        def j_slot_len(prefix_len: int) -> int:
            if prefix_len > 0:
                return prefix_len + ins_len
            return 6 if (branch_va + 6 <= code_va1 and branch_va + 5 not in site_bytes) else ins_len

        r0 = run_probe(branch_va)
        if r0.get("type") == "dll":
            rsp0 = r0["rsp"]
            if mnemonic == "call" and rsp0 == RSP_TEST - 8 and r0["canary0_intact"] and valid_next(branch_va, r0["top_ret"]):
                ret_ip = r0["top_ret"]
                return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                        "slot_len": ret_ip - branch_va, "prefix_len": 0, "kind": "call", "api": r0["api"], "next_ip": ret_ip}
            if rsp0 == RSP_TEST and r0["canary0_intact"] and r0["top_ret"] == CANARY_BASE:
                return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                        "slot_len": j_slot_len(0), "prefix_len": 0, "kind": "jmp", "api": r0["api"], "next_ip": None}
            if rsp0 in (RSP_TEST, RSP_TEST + 8):
                off = branch_va - img_base
                cands = []
                if off >= 1 and (branch_va - 1) >= code_va0 and (branch_va - 1) not in site_bytes and (0x50 <= dump[off - 1] <= 0x57):
                    cands.append(1)
                if off >= 2 and (branch_va - 2) >= code_va0 and (branch_va - 2) not in site_bytes and (branch_va - 1) not in site_bytes and dump[off - 2] in (0x41,) and (0x50 <= dump[off - 1] <= 0x57):
                    cands.append(2)
                for plen in cands:
                    rp = run_probe(branch_va - plen)
                    if rp.get("type") == "dll" and rp["canary0_intact"]:
                        slot_start = branch_va - plen
                        if rp["rsp"] == RSP_TEST - 8 and valid_next(slot_start, rp["top_ret"]):
                            ret_ip = rp["top_ret"]
                            return {"slot_rva": hex(slot_start - img_base), "branch_rva": hex(branch_va - img_base),
                                    "slot_len": ret_ip - slot_start, "prefix_len": plen, "kind": "call", "api": rp["api"], "next_ip": ret_ip}
                        if rp["rsp"] == RSP_TEST and rp["top_ret"] == CANARY_BASE:
                            return {"slot_rva": hex(slot_start - img_base), "branch_rva": hex(branch_va - img_base),
                                    "slot_len": plen + ins_len, "prefix_len": plen, "kind": "jmp", "api": rp["api"], "next_ip": None}
        elif r0.get("type") == "ret_to_code" and valid_next(branch_va, r0["ret_ip"]):
            for nm, _ in GPR_LIST:
                if nm == "rsp":
                    continue
                val = r0["gprs"].get(nm, 0)
                if val in export_map:
                    return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                            "slot_len": r0["ret_ip"] - branch_va, "prefix_len": 0, "kind": f"mov_{nm}", "api": export_map[val], "next_ip": r0["ret_ip"]}
        return {"error": r0, "branch_rva": hex(branch_va - img_base), "next_ip": branch_va + ins_len}

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    work = deque([img_base + oep_rva] + [img_base + b for b, _, _ in pdata_rfs])
    visited, covered, site_bytes = set(), set(), set()
    sites, vm_entries, unresolved = {}, {}, {}
    vm_sections = set()
    vm_section_vas = set()
    gap_noise = 0

    def is_func_boundary(rva: int) -> bool:
        if rva <= code_rva0:
            return True
        return dump[rva - 1] in (0xCC, 0x90)

    def walk_cfg(q, reachable_pass: bool):
        nonlocal gap_noise
        while q:
            ip = q.popleft()
            if ip in visited or not (code_va0 <= ip < code_va1):
                continue
            cur = ip
            while code_va0 <= cur < code_va1 and cur not in visited:
                off = cur - img_base
                ins_list = list(cs.disasm(bytes(dump[off:min(off + 16, code_rva1)]), cur, count=1))
                if not ins_list:
                    break
                ins = ins_list[0]
                if ins.mnemonic in ("int3", "hlt", "ud2"):
                    visited.add(cur); covered.add(cur)
                    break
                br = parse_rel32_branch(bytes(ins.bytes), cur)
                if br and (img_base <= br[1] < img_base + img_size) and not (code_va0 <= br[1] < code_va1):
                    t_rva = br[1] - img_base
                    tsec, tsec_va, t_exec = sec_of_rva(t_rva)
                    if t_exec and tsec is not None and _looks_like_vm_enter_stub(dump, t_rva):
                        if reachable_pass or is_func_boundary(off):
                            vm_sections.add(tsec)
                            vm_section_vas.add(tsec_va)
                            vm_entries[cur] = {
                                "branch_rva": hex(off), "mnemonic": br[0],
                                "target_va": hex(br[1]), "target_sec": tsec, "target_sec_va": hex(tsec_va),
                                "reachable": reachable_pass, "probe_api": None,
                            }
                        else:
                            gap_noise += 1
                    else:
                        res = probe_callsite(cur, ins.size, br[0], site_bytes)
                        if "error" not in res:
                            slot_start = img_base + int(res["slot_rva"], 16)
                            slot_end = slot_start + res["slot_len"]
                            if not any(b in site_bytes for b in range(slot_start, slot_end)):
                                sites[cur] = {**res, "reachable": reachable_pass}
                                visited.add(cur); visited.add(slot_start)
                                for addr_b in range(slot_start, min(slot_end, code_va1)):
                                    covered.add(addr_b); site_bytes.add(addr_b)
                                nxt = res.get("next_ip")
                                if nxt and code_va0 <= nxt < code_va1:
                                    cur = nxt
                                    continue
                                break
                        else:
                            if t_exec and tsec is not None:
                                if reachable_pass or is_func_boundary(off):
                                    vm_sections.add(tsec)
                                    vm_section_vas.add(tsec_va)
                                    vm_entries[cur] = {
                                        "branch_rva": hex(off), "mnemonic": br[0],
                                        "target_va": hex(br[1]), "target_sec": tsec, "target_sec_va": hex(tsec_va),
                                        "reachable": reachable_pass,
                                        "probe_api": res["error"].get("api") if isinstance(res.get("error"), dict) else None,
                                    }
                                else:
                                    gap_noise += 1
                                    unresolved[cur] = {**res, "target_va": hex(br[1]), "target_sec": tsec, "reachable": False}
                            else:
                                unresolved[cur] = {**res, "target_va": hex(br[1]), "target_sec": tsec, "reachable": reachable_pass}

                visited.add(cur)
                for b_off in range(ins.size):
                    covered.add(cur + b_off)
                if ins.mnemonic == "jmp":
                    if br and code_va0 <= br[1] < code_va1:
                        q.append(br[1])
                    break
                if ins.mnemonic in ("ret", "retf", "iret", "iretq"):
                    break
                if ins.mnemonic == "call":
                    if br and code_va0 <= br[1] < code_va1:
                        q.append(br[1])
                    cur += ins.size
                    continue
                if ins.mnemonic.startswith("j"):
                    op = ins.op_str.strip()
                    if op.startswith("0x"):
                        try:
                            tgt = int(op, 16)
                            if code_va0 <= tgt < code_va1:
                                q.append(tgt)
                        except ValueError:
                            pass
                    cur += ins.size
                    continue
                cur += ins.size

    walk_cfg(work, reachable_pass=True)
    pos = code_rva0
    while pos < code_rva1:
        va = img_base + pos
        if va not in covered and dump[pos] not in (0xCC, 0x00, 0x90):
            walk_cfg(deque([va]), reachable_pass=False)
        pos += 1

    pe.close()
    has_vm = bool(vm_entries) or bool(vm_sections)
    secondary = summary.get("secondary_entry")
    retain_startup = bool(secondary and not summary.get("oep")
                          and int(secondary["section_rva"], 16) in vm_section_vas)
    return {
        "oep_rva": None if retain_startup else hex(oep_rva),
        "retain_startup": retain_startup,
        "startup_imports": _startup_imports(summary, vm_section_vas) if retain_startup else [],
        "oep_reached_directly": bool(summary.get("oep")),
        "runtime_image_base": hex(img_base),
        "code_sec": summary["code_sec"],
        "code_range": [hex(code_rva0), hex(code_rva1)],
        "pdata_seeds": len(pdata_rfs),
        "has_virtualized_code": has_vm,
        "vm_sections": sorted(vm_sections),
        "vm_section_vas": [hex(v) for v in sorted(vm_section_vas)],
        "vm_entries_count": len(vm_entries),
        "iat_sites_count": len(sites),
        "unresolved_count": len(unresolved),
        "gap_noise_count": gap_noise,
        "iat_sites": [sites[k] for k in sorted(sites)],
        "vm_entries": [vm_entries[k] for k in sorted(vm_entries)],
        "unresolved_sites": [unresolved[k] for k in sorted(unresolved)],
    }

import ctypes
import struct
from bisect import bisect_right
from pathlib import Path

import pefile
import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import (
    GPR_ORDER,
    PAGE,
    WIN32_SYSTEM_DIR,
    align_up,
    load_apiset_schema,
    load_system_dll,
    resolve_apiset_dll,
    write_unicode_string,
)


class Win64Env:
    STACK_BASE = 0x00100000
    STACK_SIZE = 0x00200000
    RSP_INIT = 0x002F0000
    RET_SENTINEL = 0x55550000
    EXC_RET_SENTINEL = 0x55560000

    TEB_ADDR = 0x00007FF700000000
    PEB_ADDR = 0x00007FF700010000
    PP_ADDR = 0x00007FF700020000
    LDR_ADDR = 0x00007FF700040000
    LDR_SIZE = 0x00100000
    APISET_ADDR = 0x00007FF700140000

    DLL_HOOK_BEGIN = 0x00007FF800000000
    DLL_HOOK_END = 0x00007FFA00000000
    VIEW_BASE_START = 0x00007FFA00000000

    HEAP_BASE = 0x0000010000000000
    HEAP_INIT_SIZE = 0x08000000
    KUSD = 0x7FFE0000

    def __init__(self, uc: unicorn.Uc, pe, target_path: Path, img_base: int, img_size: int, code_va0: int, code_va1: int):
        self.uc = uc
        self.pe = pe
        self.target_path = target_path
        self.img_base = img_base
        self.img_size = img_size
        self.code_va0 = code_va0
        self.code_va1 = code_va1

        self.export_map = {}
        self.dll_meta = {}
        self.dll_aliases = {}
        self.rev_export = {}
        self.fwd_export = {}
        self.ssn_map = {}

        self.alloc_blocks = {}
        self.heap_cursor = [self.HEAP_BASE + 0x10000]
        self.heap_mapped_end = self.HEAP_BASE + self.HEAP_INIT_SIZE
        self.section_handles = {}
        self.file_handles = {}
        self.debug_handles = set()
        self.valid_handles = {0x10, 0x14, 0x18}
        self.snap_iter = {}
        self.thread_hidden = False
        self.next_handle = 0x9000

        self.dll_cursor = 0x00007FF840000000
        self.view_cursor = self.VIEW_BASE_START

        self.ldr_entry_addrs = []
        self.ldr_str_cursor = self.LDR_ADDR + 0x20000
        self.ldr_ready = False

        self.veh_handlers = []
        self.pending_exc = []
        self.exc_cursor = 0x140000
        self.runtime_pdata_tables = []

        self.api_events = []
        self.code_reprotected = False

        self._setup_dlls()
        self._setup_teb_peb_stack()

    def _pe_image_size(self, dll_path: Path) -> int:
        try:
            tmp = pefile.PE(data=dll_path.read_bytes(), fast_load=True)
            sz = align_up(max(tmp.OPTIONAL_HEADER.SizeOfImage, PAGE))
            tmp.close()
            return sz
        except Exception:
            return 0x01000000

    def alloc_dll_va(self, need_sz: int) -> int:
        sz = align_up(max(need_sz, PAGE), 0x10000)
        cand = align_up(self.dll_cursor, 0x100000)
        while cand + sz <= self.DLL_HOOK_END:
            if self.is_region_free(cand, sz):
                self.dll_cursor = align_up(cand + sz + 0x100000, 0x100000)
                return cand
            cand += 0x100000
        raise RuntimeError(f"out of DLL virtual address space for size 0x{sz:x}")

    def alloc_view_va(self, need_sz: int) -> int:
        sz = align_up(max(need_sz, PAGE), 0x10000)
        cand = align_up(self.view_cursor, 0x10000)
        while cand + sz < 0x00007FFE00000000:
            if self.is_region_free(cand, sz):
                self.view_cursor = align_up(cand + sz + 0x10000, 0x10000)
                return cand
            cand += 0x100000
        raise RuntimeError(f"out of section view VA space for size 0x{sz:x}")

    def _map_system_dll(self, dll_name: str, base_addr: int):
        b, sz, exps, smap, rev_exps, fwd_exps = load_system_dll(dll_name, base_addr, self.uc)
        self.export_map.update(exps)
        self.ssn_map.update(smap)
        self.rev_export.update(rev_exps)
        self.fwd_export.update(fwd_exps)
        self.dll_meta[dll_name.lower()] = (b, sz)
        if self.ldr_ready:
            self._append_ldr_module(dll_name.lower(), str(WIN32_SYSTEM_DIR / dll_name), b, sz, b + 0x1000)
        return b, sz

    def ensure_dll_mapped(self, name_raw: str):
        nm = name_raw.strip().lower()
        if not nm:
            return 0, ""
        base_nm = Path(nm.replace("\\", "/")).name
        if "." not in base_nm:
            base_nm += ".dll"

        if base_nm in self.dll_aliases:
            real_nm = self.dll_aliases[base_nm]
            return self.dll_meta[real_nm][0], real_nm
        if base_nm in self.dll_meta:
            return self.dll_meta[base_nm][0], base_nm

        apiset_host = resolve_apiset_dll(base_nm)
        if apiset_host:
            b, real_nm = self.ensure_dll_mapped(apiset_host)
            if b:
                self.dll_aliases[base_nm] = real_nm
                return b, real_nm

        sys_p = WIN32_SYSTEM_DIR / base_nm
        if sys_p.is_file():
            need_sz = self._pe_image_size(sys_p)
            nb = self.alloc_dll_va(need_sz)
            self._map_system_dll(sys_p.name, nb)
            return nb, base_nm
        return 0, base_nm

    def resolve_export(self, dll_name: str, proc_name: str, _depth: int = 0) -> int:
        if not dll_name or not proc_name or _depth > 8:
            return 0
        dn = Path(dll_name.strip().replace("\\", "/")).name.lower()
        if "." not in dn:
            dn += ".dll"
        pn = proc_name.strip().lower()
        if pn.startswith("#"):
            pn = f"ord_{pn[1:]}"

        if dn in self.dll_aliases:
            dn = self.dll_aliases[dn]
        else:
            apiset_host = resolve_apiset_dll(dn)
            if apiset_host:
                _, dn = self.ensure_dll_mapped(apiset_host)

        if dn not in self.dll_meta:
            b, dn = self.ensure_dll_mapped(dn)
            if not b:
                return 0

        va = self.rev_export.get(f"{dn}!{pn}")
        if va:
            return va

        fwd = self.fwd_export.get(f"{dn}!{pn}")
        if fwd and "." in fwd:
            td, tf = fwd.split(".", 1)
            if tf.startswith("#"):
                tf = f"ord_{tf[1:]}"
            _, tdname = self.ensure_dll_mapped(td + ".dll")
            if tdname:
                va = self.resolve_export(tdname, tf, _depth + 1)
                if va:
                    return va

        if dn == "kernel32.dll":
            va = self.resolve_export("kernelbase.dll", pn, _depth + 1)
            if va:
                return va
        if dn == "kernelbase.dll":
            va = self.resolve_export("ntdll.dll", pn, _depth + 1)
            if va:
                return va
        return 0

    def find_dll_by_base(self, base: int):
        for dn, (db, dsz) in self.dll_meta.items():
            if db <= base < db + dsz:
                return dn
        return None

    def _setup_dlls(self):
        sys_bases = {
            "ntdll.dll":      0x7FF800000000,
            "kernel32.dll":   0x7FF810000000,
            "KERNELBASE.dll": 0x7FF820000000,
            "bcrypt.dll":     0x7FF830000000,
        }
        for dname, dbase in sys_bases.items():
            if (WIN32_SYSTEM_DIR / dname).is_file():
                self._map_system_dll(dname, dbase)

        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_raw = entry.dll.decode("latin-1", errors="replace")
            _, mapped_dn = self.ensure_dll_mapped(dll_raw)
            dll = mapped_dn or dll_raw.lower()
            for imp in entry.imports:
                if imp.name:
                    pn = imp.name.decode("latin-1", errors="replace")
                elif imp.ordinal:
                    pn = f"ord_{imp.ordinal}"
                else:
                    continue
                va = self.resolve_export(dll, pn)
                if va:
                    self.uc.mem_write(imp.address, struct.pack("<Q", va))

    def _append_ldr_module(self, bn: str, fn: str, mb: int, msz: int, ep: int):
        idx = len(self.ldr_entry_addrs)
        ea = self.LDR_ADDR + 0x200 + idx * 0x140
        if ea + 0x140 >= self.LDR_ADDR + 0x20000:
            return
        if self.ldr_str_cursor + 0x400 >= self.LDR_ADDR + self.LDR_SIZE:
            return

        uc = self.uc
        uc.mem_write(ea + 0x30, struct.pack("<Q", mb))
        uc.mem_write(ea + 0x38, struct.pack("<Q", ep))
        uc.mem_write(ea + 0x40, struct.pack("<I", msz))
        write_unicode_string(uc, ea + 0x48, self.ldr_str_cursor, fn)
        self.ldr_str_cursor += 0x200
        write_unicode_string(uc, ea + 0x58, self.ldr_str_cursor, bn)
        self.ldr_str_cursor += 0x100
        uc.mem_write(ea + 0x68, struct.pack("<I", 0x00004004))

        self.ldr_entry_addrs.append(ea)
        self._relink_ldr_lists()

    def _relink_ldr_lists(self):
        uc = self.uc
        load_head, mem_head, init_head = self.LDR_ADDR + 0x10, self.LDR_ADDR + 0x20, self.LDR_ADDR + 0x30
        n = len(self.ldr_entry_addrs)
        if n == 0:
            return
        for head, offset in ((load_head, 0x00), (mem_head, 0x10), (init_head, 0x20)):
            for i, ea in enumerate(self.ldr_entry_addrs):
                nxt = self.ldr_entry_addrs[i + 1] + offset if i + 1 < n else head
                prv = self.ldr_entry_addrs[i - 1] + offset if i > 0 else head
                uc.mem_write(ea + offset, struct.pack("<QQ", nxt, prv))
            uc.mem_write(head, struct.pack("<QQ", self.ldr_entry_addrs[0] + offset, self.ldr_entry_addrs[-1] + offset))

    def _setup_teb_peb_stack(self):
        uc = self.uc
        uc.mem_map(self.STACK_BASE, self.STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.reg_write(uc_x86.UC_X86_REG_RSP, self.RSP_INIT)

        uc.mem_map(self.RET_SENTINEL, PAGE, unicorn.UC_PROT_ALL)
        uc.mem_write(self.RET_SENTINEL, b"\xc3")
        uc.mem_map(self.EXC_RET_SENTINEL, PAGE, unicorn.UC_PROT_ALL)
        uc.mem_write(self.EXC_RET_SENTINEL, b"\xc3")
        uc.mem_write(self.RSP_INIT, struct.pack("<Q", self.RET_SENTINEL))

        uc.mem_map(self.TEB_ADDR, 0x40000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(self.LDR_ADDR, self.LDR_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)

        apiset_raw, _, _ = load_apiset_schema()
        apiset_ptr = 0
        if apiset_raw:
            apiset_sz = align_up(len(apiset_raw), PAGE)
            uc.mem_map(self.APISET_ADDR, apiset_sz, unicorn.UC_PROT_READ)
            uc.mem_write(self.APISET_ADDR, apiset_raw)
            apiset_ptr = self.APISET_ADDR

        uc.mem_map(self.HEAP_BASE, self.HEAP_INIT_SIZE, unicorn.UC_PROT_ALL)
        uc.mem_write(self.HEAP_BASE + 0x70, struct.pack("<II", 2, 0))

        uc.mem_write(self.TEB_ADDR + 0x08, struct.pack("<Q", self.STACK_BASE + self.STACK_SIZE))
        uc.mem_write(self.TEB_ADDR + 0x10, struct.pack("<Q", self.STACK_BASE))
        uc.mem_write(self.TEB_ADDR + 0x30, struct.pack("<Q", self.TEB_ADDR))
        uc.mem_write(self.TEB_ADDR + 0x40, struct.pack("<Q", 0x1234))
        uc.mem_write(self.TEB_ADDR + 0x48, struct.pack("<Q", 0x5678))
        uc.mem_write(self.TEB_ADDR + 0x60, struct.pack("<Q", self.PEB_ADDR))

        uc.mem_write(self.PEB_ADDR + 0x02, struct.pack("<B", 0))
        uc.mem_write(self.PEB_ADDR + 0x10, struct.pack("<Q", self.img_base))
        uc.mem_write(self.PEB_ADDR + 0x18, struct.pack("<Q", self.LDR_ADDR))
        uc.mem_write(self.PEB_ADDR + 0x20, struct.pack("<Q", self.PP_ADDR))
        uc.mem_write(self.PEB_ADDR + 0x30, struct.pack("<Q", self.HEAP_BASE))
        uc.mem_write(self.PEB_ADDR + 0x68, struct.pack("<Q", apiset_ptr))
        uc.mem_write(self.PEB_ADDR + 0xBC, struct.pack("<I", 0))

        real_kusd = bytearray((ctypes.c_uint8 * PAGE).from_address(0x7FFE0000))
        real_kusd[0x2d4] = 0
        nt_major, nt_minor = struct.unpack_from("<II", real_kusd, 0x26C)
        nt_build = struct.unpack_from("<I", real_kusd, 0x260)[0]
        uc.mem_write(self.PEB_ADDR + 0x118, struct.pack("<IIHI", nt_major, nt_minor, nt_build, 2))

        uc.mem_write(self.PP_ADDR + 0x00, struct.pack("<II", 0x400, 0x400))
        uc.mem_write(self.PP_ADDR + 0x20, struct.pack("<QQQ", 0x10, 0x14, 0x18))
        write_unicode_string(uc, self.PP_ADDR + 0x60, self.PP_ADDR + 0x1000, str(self.target_path))
        write_unicode_string(uc, self.PP_ADDR + 0x70, self.PP_ADDR + 0x1800, f'"{self.target_path}"')

        uc.mem_write(self.LDR_ADDR + 0x00, struct.pack("<I", 0x58))
        uc.mem_write(self.LDR_ADDR + 0x04, struct.pack("<I", 1))
        self.ldr_ready = True

        self._append_ldr_module(
            self.target_path.name,
            str(self.target_path),
            self.img_base,
            self.img_size,
            self.img_base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        )
        for dname, (dbase, dsz) in self.dll_meta.items():
            self._append_ldr_module(dname, str(WIN32_SYSTEM_DIR / dname), dbase, dsz, dbase + 0x1000)

        uc.reg_write(uc_x86.UC_X86_REG_GS_BASE, self.TEB_ADDR)
        uc.mem_map(self.KUSD, PAGE, unicorn.UC_PROT_READ)
        uc.mem_write(self.KUSD, bytes(real_kusd))

    def alloc_handle(self) -> int:
        h = self.next_handle
        self.next_handle += 4
        self.valid_handles.add(h)
        return h

    def alloc_mem(self, size_req: int) -> int:
        sz = align_up(max(size_req, 16))
        addr = self.heap_cursor[0]
        end_need = addr + sz + PAGE
        if end_need > self.heap_mapped_end:
            grow = align_up(max(end_need - self.heap_mapped_end, 0x01000000), 0x10000)
            if self.is_region_free(self.heap_mapped_end, grow):
                self.uc.mem_map(self.heap_mapped_end, grow, unicorn.UC_PROT_ALL)
                self.heap_mapped_end += grow
            else:
                addr = self.alloc_view_va(sz)
                self.uc.mem_map(addr, sz, unicorn.UC_PROT_ALL)
                self.alloc_blocks[addr] = size_req
                return addr
        self.heap_cursor[0] = end_need
        self.alloc_blocks[addr] = size_req
        return addr

    def extract_heap_context(self, dump_bytes: bytes) -> dict:
        if not self.alloc_blocks:
            return {}
        heap_lo = self.HEAP_BASE + 0x10000
        heap_hi = self.heap_cursor[0]
        if heap_hi <= heap_lo:
            return {}

        blocks = sorted(
            (b, max(sz, 16)) for b, sz in self.alloc_blocks.items()
            if heap_lo <= b < heap_hi and sz <= 0x100000
        )
        if not blocks:
            return {}

        bases = [b for b, _ in blocks]

        def references(data: bytes, start: int = 0):
            # Packed fields can start at any byte. Search for the shared high
            # bytes first, then verify the full pointer against a live allocation.
            low_bytes = ((heap_lo ^ (heap_hi - 1)).bit_length() + 7) // 8
            suffix = struct.pack("<Q", heap_lo)[low_bytes:]
            pos = start + low_bytes
            while (pos := data.find(suffix, pos)) != -1:
                off = pos - low_bytes
                pos += 1
                val = struct.unpack_from("<Q", data, off)[0]
                idx = bisect_right(bases, val) - 1
                if idx >= 0:
                    b, sz = blocks[idx]
                    if val < b + sz:
                        yield off, val, b, sz

        refs = []
        referenced_bases = {}
        for off, val, b, sz in references(dump_bytes, 0x1000):
            refs.append({"image_rva": off, "target_va": val, "block_va": b, "offset_in_block": val - b})
            referenced_bases[b] = sz

        if not referenced_bases:
            return {}

        captured = {}
        child_refs = []
        queue = list(referenced_bases.items())
        while queue:
            b, sz = queue.pop(0)
            if b in captured:
                continue
            try:
                raw = bytes(self.uc.mem_read(b, sz))
            except Exception:
                continue
            captured[b] = raw
            for qoff, qval, cb, csz in references(raw):
                child_refs.append({
                    "parent_va": b,
                    "offset_in_parent": qoff,
                    "child_va": cb,
                    "offset_in_child": qval - cb,
                })
                if cb not in captured and len(captured) < 32:
                    queue.append((cb, csz))

        return {
            "blocks": {hex(b): raw.hex() for b, raw in captured.items()},
            "image_refs": refs,
            "child_refs": child_refs,
        }

    def is_region_free(self, base: int, sz: int) -> bool:
        if base < 0x10000 or sz <= 0 or base + sz > 0x7FFFFFFEFFFF:
            return False
        end = base + sz - 1
        for rb, re, _ in self.uc.mem_regions():
            if not (end < rb or base > re):
                return False
        return True

    def is_writable(self, addr: int, sz: int) -> bool:
        if not addr or sz <= 0:
            return False
        for rb, re, perms in self.uc.mem_regions():
            if rb <= addr and addr + sz - 1 <= re:
                return (perms & unicorn.UC_PROT_WRITE) != 0
        return False

    def safe_write(self, addr: int, data: bytes) -> bool:
        if not addr:
            return False
        try:
            self.uc.mem_write(addr, data)
            return True
        except Exception:
            return False

    def query_memory_basic_info(self, addr: int) -> bytes:
        base_p = addr & ~0xFFF
        regs = sorted((rb, re, perms) for rb, re, perms in self.uc.mem_regions())
        for rb, re, perms in regs:
            if rb <= base_p <= re:
                reg_sz = (re + 1) - base_p
                if (perms & unicorn.UC_PROT_ALL) == unicorn.UC_PROT_ALL:
                    prot = 0x40
                elif (perms & (unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)) == (unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC):
                    prot = 0x20
                elif perms & unicorn.UC_PROT_WRITE:
                    prot = 0x04
                elif perms & unicorn.UC_PROT_READ:
                    prot = 0x02
                else:
                    prot = 0x01
                is_img = (self.img_base <= base_p < self.img_base + self.img_size) or any(
                    db <= base_p < db + dsz for db, dsz in self.dll_meta.values()
                )
                return struct.pack("<QQIIQIIII", base_p, rb, 0x40 if is_img else 0x04, 0, reg_sz, 0x1000, prot, 0x1000000 if is_img else 0x20000, 0)
        next_rb = min((rb for rb, _, _ in regs if rb > base_p), default=0x7FFFFFFF0000)
        return struct.pack("<QQIIQIIII", base_p, 0, 0, 0, max(next_rb - base_p, PAGE), 0x10000, 0x01, 0, 0)

    def read_cstr(self, addr: int, maxlen: int = 256) -> str:
        if not addr:
            return ""
        out = bytearray()
        for i in range(maxlen):
            try:
                b = bytes(self.uc.mem_read(addr + i, 1))[0]
            except Exception:
                break
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1", errors="replace")

    def read_wstr(self, addr: int, maxlen: int = 256) -> str:
        if not addr:
            return ""
        out = bytearray()
        for i in range(0, maxlen * 2, 2):
            try:
                b = bytes(self.uc.mem_read(addr + i, 2))
            except Exception:
                break
            if b == b"\x00\x00":
                break
            out.extend(b)
        return out.decode("utf-16le", errors="replace")

    def read_unicode_str(self, us_addr: int) -> str:
        if not us_addr:
            return ""
        try:
            length, _, _, buf = struct.unpack("<HHIQ", self.uc.mem_read(us_addr, 16))
            if buf and length:
                return bytes(self.uc.mem_read(buf, min(length, 512))).decode("utf-16le", errors="replace")
        except Exception:
            pass
        return ""

    def read_ansi_str(self, as_addr: int) -> str:
        if not as_addr:
            return ""
        try:
            length, _, _, buf = struct.unpack("<HHIQ", self.uc.mem_read(as_addr, 16))
            if buf and length:
                return bytes(self.uc.mem_read(buf, min(length, 512))).decode("latin-1", errors="replace")
        except Exception:
            pass
        return ""

    def save_ctx_to(self, ctx_ptr: int, rip_val: int, rsp_val: int, eflags_val: int):
        buf = bytearray(0x4D0)
        struct.pack_into("<II6HI", buf, 0x30, 0x0010001F, 0x1F80, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B, eflags_val & ~0x100)
        vals = [self.uc.reg_read(r) for r in GPR_ORDER]
        vals[4] = rsp_val
        struct.pack_into("<16QQ", buf, 0x78, *vals, rip_val)
        self.uc.mem_write(ctx_ptr, bytes(buf))

    def restore_ctx_from(self, ctx_ptr: int, override_rip=None, override_rsp=None, override_rax=None):
        raw_c = bytes(self.uc.mem_read(ctx_ptr, 0x100))
        ef = struct.unpack_from("<I", raw_c, 0x44)[0]
        vals = list(struct.unpack_from("<16QQ", raw_c, 0x78))
        rip_v = vals[16]
        if override_rax is not None:
            vals[0] = override_rax
        if override_rsp is not None:
            vals[4] = override_rsp
        if override_rip is not None:
            rip_v = override_rip
            ef &= ~0x100
        for rc, v in zip(GPR_ORDER, vals[:16]):
            self.uc.reg_write(rc, v)
        self.uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, ef)
        self.uc.reg_write(uc_x86.UC_X86_REG_RIP, rip_v)

    def _find_rf_entry(self, rva: int):
        ex_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if not ex_dir.VirtualAddress or ex_dir.Size < 12:
            return None
        tbl = bytes(self.uc.mem_read(self.img_base + ex_dir.VirtualAddress, ex_dir.Size))
        for off in range(0, len(tbl) - 11, 12):
            b_r, e_r, u_r = struct.unpack_from("<III", tbl, off)
            if b_r <= rva < e_r:
                return self.img_base + ex_dir.VirtualAddress + off, b_r, e_r, u_r
        return None

    def _compute_establisher_and_handler(self, u_rva: int, gpr_vals: list[int]):
        cur_u = u_rva
        est_frame = None
        for _ in range(16):
            hdr = bytes(self.uc.mem_read(self.img_base + cur_u, 4))
            vf, _, cnt, fr_byte = hdr[0], hdr[1], hdr[2], hdr[3]
            flags = (vf >> 3) & 0x1F
            if est_frame is None:
                freg, foff = fr_byte & 0xF, (fr_byte >> 4) & 0xF
                est_frame = (gpr_vals[freg] - 16 * foff) if freg != 0 else gpr_vals[4]
            extra_rva = cur_u + 4 + ((cnt + 1) & ~1) * 2
            if flags & 1:
                eh_rva = struct.unpack_from("<I", self.uc.mem_read(self.img_base + extra_rva, 4))[0]
                return est_frame, self.img_base + eh_rva, self.img_base + extra_rva + 4
            if flags & 4:
                _, _, cur_u = struct.unpack_from("<III", self.uc.mem_read(self.img_base + extra_rva, 12))
                continue
            break
        return est_frame, 0, 0

    def on_intr(self, uc_obj, intno, user_data):
        rip = uc_obj.reg_read(uc_x86.UC_X86_REG_RIP)
        rsp = uc_obj.reg_read(uc_x86.UC_X86_REG_RSP)
        ef = uc_obj.reg_read(uc_x86.UC_X86_REG_EFLAGS)
        uc_obj.reg_write(uc_x86.UC_X86_REG_EFLAGS, ef & ~0x100)
        ex_map = {0: 0xC0000094, 1: 0x80000004, 3: 0x80000003, 6: 0xC000001D, 13: 0xC0000096, 14: 0xC0000005}
        ex_code = ex_map.get(intno, 0xC0000005)

        rva = rip - self.img_base if self.img_base <= rip < self.img_base + self.img_size else -1
        rf = self._find_rf_entry(rva) if rva >= 0 else None
        gpr_vals = [uc_obj.reg_read(r) for r in GPR_ORDER]
        est_frame, lang_h, h_data, rf_va = (gpr_vals[4], 0, 0, 0)
        if rf:
            rf_va, _, _, u_rva = rf
            est_frame, lang_h, h_data = self._compute_establisher_and_handler(u_rva, gpr_vals)

        blk = self.exc_cursor
        self.exc_cursor += 0x1000
        if self.exc_cursor >= 0x1E0000:
            self.exc_cursor = 0x140000
        er_ptr, ctx_ptr, dc_ptr, ep_ptr, exc_rsp = blk, blk + 0x100, blk + 0x600, blk + 0x680, blk + 0xE00
        er_buf = bytearray(0x98)
        struct.pack_into("<IIQQI", er_buf, 0x00, ex_code, 0, 0, rip, 0)
        uc_obj.mem_write(er_ptr, bytes(er_buf))
        self.save_ctx_to(ctx_ptr, rip, rsp, ef)
        uc_obj.mem_write(dc_ptr, struct.pack("<9QI", rip, self.img_base, rf_va, est_frame, 0, ctx_ptr, lang_h, h_data, 0, 0))
        uc_obj.mem_write(ep_ptr, struct.pack("<QQ", er_ptr, ctx_ptr))

        if self.veh_handlers:
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({"mode": "veh", "ctx_ptr": ctx_ptr, "lang_h": lang_h, "er_ptr": er_ptr, "est_frame": est_frame, "dc_ptr": dc_ptr})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, ep_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, self.veh_handlers[0])
            return
        if lang_h:
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({"mode": "seh", "ctx_ptr": ctx_ptr, "lang_h": lang_h, "er_ptr": er_ptr, "est_frame": est_frame, "dc_ptr": dc_ptr})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, er_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, est_frame)
            uc_obj.reg_write(uc_x86.UC_X86_REG_R8, ctx_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_R9, dc_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, lang_h)
            return
        uc_obj.emu_stop()

    def on_exc_ret(self, uc_obj, address, size, user_data):
        disp = uc_obj.reg_read(uc_x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        rec = self.pending_exc.pop() if self.pending_exc else None
        if not rec:
            uc_obj.emu_stop()
            return
        if rec["mode"] == "veh" and disp != 0xFFFFFFFF and rec["lang_h"]:
            exc_rsp = rec["dc_ptr"] + 0x800
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({**rec, "mode": "seh"})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, rec["er_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, rec["est_frame"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_R8, rec["ctx_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_R9, rec["dc_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, rec["lang_h"])
            return
        if disp == 0 or (rec["mode"] == "veh" and disp == 0xFFFFFFFF):
            self.restore_ctx_from(rec["ctx_ptr"])
            return
        uc_obj.emu_stop()

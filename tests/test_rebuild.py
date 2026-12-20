import struct
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import unicorn

from core.emulator import _trace_import_resolution
from core.iat_resolver import _startup_imports
from core.rebuilder import (_build_vmpctx_section, _restore_import_mirror,
                            _restore_startup_imports, build_idata_blob)
from core.win64_env import Win64Env


class HeapContextTests(unittest.TestCase):
    def test_unaligned_image_and_child_references(self):
        env = Win64Env.__new__(Win64Env)
        parent = env.HEAP_BASE + 0x10000
        child = parent + 0x2000
        env.alloc_blocks = {parent: 32, child: 16}
        env.heap_cursor = [child + 0x2000]
        blocks = {parent: bytes(3) + struct.pack("<Q", child + 5) + bytes(21),
                  child: bytes(16)}
        env.uc = Mock()
        env.uc.mem_read.side_effect = lambda va, size: blocks[va]
        image = bytearray(0x2000)
        struct.pack_into("<Q", image, 0x1001, parent + 7)
        struct.pack_into("<Q", image, 0x1020, parent + 32)  # outside the allocation
        struct.pack_into("<Q", image, 0x1ff8, child)
        ctx = env.extract_heap_context(bytes(image))
        self.assertEqual([r["image_rva"] for r in ctx["image_refs"]], [0x1001, 0x1ff8])
        base = 0x140000000
        blob, refs = _build_vmpctx_section(ctx, base + 0x2000, base, image, [(0x1000, 0x2000)])
        self.assertEqual(refs, 2)
        self.assertEqual(struct.unpack_from("<Q", image, 0x1001)[0], base + 0x2007)
        self.assertEqual(struct.unpack_from("<Q", blob, 3)[0], base + 0x2025)
        self.assertEqual(struct.unpack_from("<Q", image, 0x1ff8)[0], base + 0x2020)


class ImportMirrorTests(unittest.TestCase):
    def setUp(self):
        directories = [SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
        directories[1] = SimpleNamespace(VirtualAddress=0x4000, Size=60)
        directories[12] = SimpleNamespace(VirtualAddress=0x3000, Size=40)
        self.pe = Mock()
        self.pe.OPTIONAL_HEADER = SimpleNamespace(DATA_DIRECTORY=directories, SectionAlignment=0x1000)
        self.pe.sections = [SimpleNamespace(Name=b".rdata\0\0", SizeOfRawData=0,
                                            VirtualAddress=0x1000, Misc_VirtualSize=0x80)]
        self.pe.get_section_by_rva.return_value.IMAGE_SCN_MEM_WRITE = True
        self.pe.DIRECTORY_ENTRY_IMPORT = [
            SimpleNamespace(struct=SimpleNamespace(FirstThunk=0x3000, OriginalFirstThunk=0x4100, Name=0x4200),
                            imports=[1, 2]),
            SimpleNamespace(struct=SimpleNamespace(FirstThunk=0x3018, OriginalFirstThunk=0x4118, Name=0x4210),
                            imports=[3]),
        ]
        self.image = bytearray(0x5000)
        struct.pack_into("<5Q", self.image, 0x3000, 0x7ffa00000001, 0x7ffa00000002, 0, 0x7ffb00000003, 0)
        struct.pack_into("<5Q", self.image, 0x4100, 0x4300, 0x4310, 0, 0x4320, 0)
        self.image[0x1000:0x1028] = self.image[0x3018:0x3028] + self.image[0x3000:0x3018]
        self.pe.get_data.side_effect = lambda va, size: bytes(self.image[va:va + size])

    def test_reordered_arrays_keep_their_addresses(self):
        self.assertEqual(_restore_import_mirror(self.pe, self.image, True), 3)
        dirs = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        self.assertEqual((dirs[12].VirtualAddress, dirs[12].Size), (0x1000, 40))
        self.assertEqual(struct.unpack_from("<5Q", self.image, 0x1000), (0x4320, 0, 0x4300, 0x4310, 0))
        self.assertEqual(struct.unpack_from("<I", self.image, dirs[1].VirtualAddress + 56)[0], 0x1000)
        self.assertEqual(struct.unpack_from("<I", self.image, dirs[1].VirtualAddress + 76)[0], 0x1010)

    def test_partial_match_does_not_create_descriptors(self):
        self.image[0x1018] ^= 1
        before = bytes(self.image)
        self.assertEqual(_restore_import_mirror(self.pe, self.image, True), 0)
        self.assertEqual(before, self.image)

    def test_read_only_original_iat_keeps_original_directory(self):
        self.pe.get_section_by_rva.return_value.IMAGE_SCN_MEM_WRITE = False
        self.assertEqual(_restore_import_mirror(self.pe, self.image, True), 0)
        self.assertEqual(self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[12].VirtualAddress, 0x3000)
        self.assertEqual(self.image[0x1000:0x1028], bytes(40))


class StartupImportTests(unittest.TestCase):
    @patch("core.emulator.pefile.PE")
    def test_lookup_requires_a_matching_module_and_store(self, image):
        table = image.return_value.__enter__.return_value.DIRECTORY_ENTRY_EXPORT
        table.struct = SimpleNamespace(AddressOfFunctions=0x100, NumberOfFunctions=2, Base=1)
        table.symbols = [SimpleNamespace(ordinal=1, name=b"Alias", address=0x600),
                         SimpleNamespace(ordinal=2, name=b"Exact", address=0x600)]
        env = SimpleNamespace(pe=SimpleNamespace(DIRECTORY_ENTRY_IMPORT=[SimpleNamespace(dll=b"Foo.dll")]),
                              dll_meta={"foo.dll": (0x80000, 0x1000)}, img_base=0x10000, uc=Mock(),
                              api_events=[{"api": "kernel32.dll!GetModuleHandleA", "dll": "FOO.dll"}],
                              code_reprotected=False)
        records = _trace_import_resolution(env, [{"va": 0x2000, "vsize": 0x500}])
        hooks = {c.args[0]: c.args[1:] for c in env.uc.hook_add.call_args_list}
        lookup, metadata = hooks[unicorn.UC_HOOK_MEM_READ]
        store, section = hooks[unicorn.UC_HOOK_MEM_WRITE]
        lookup(None, None, 0x80104, 4, 0, metadata)
        store(None, None, 0x12001, 8, 0, section)
        store(None, None, 0x12020, 8, 0, section)
        lookup(None, None, 0x80100, 4, 0, metadata)
        env.api_events.append({"api": "kernel32.dll!GetModuleHandleA", "dll": "other.dll"})
        store(None, None, 0x12030, 8, 0, section)
        lookup(None, None, 0x80100, 4, 0, metadata)
        store(None, None, 0x12040, 8, 0, section)
        self.assertEqual([(r["name"], r["storage_rva"]) for r in records], [("Exact", "0x2001")])

    def test_ambiguous_and_late_lookups_are_filtered(self):
        def event(name, off, section="0x5000", count=4):
            return dict(dll="test.dll", name=name, section_rva=section,
                        storage_rva=hex(off), api_count=count)
        summary = {"secondary_entry": {"api_count": 7}, "import_resolutions": [
            event("First", 0x5010), event("First", 0x5018),
            event("Temp", 0x5020), event("Other", 0x5020),
            event("Late", 0x5030, count=8), event("NotVM", 0x7010, "0x7000"),
            event("Last", 0x5040),
        ]}
        self.assertEqual(_startup_imports(summary, {0x5000}), ["test.dll!First", "test.dll!Last"])
        summary["oep"] = {"oep_rva": "0x1000"}
        self.assertEqual(_startup_imports(summary, {0x5000}), [])

    def setUp(self):
        self.pe = Mock()
        self.pe.OPTIONAL_HEADER = SimpleNamespace(
            DATA_DIRECTORY=[SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)],
            SectionAlignment=0x1000, SizeOfImage=0xa000)
        self.pe.sections = [SimpleNamespace(Name=b".rdata", VirtualAddress=0x3000,
                                            Misc_VirtualSize=0x180, SizeOfRawData=0)]
        self.pe.DIRECTORY_ENTRY_IMPORT = [
            SimpleNamespace(dll=b"alpha.dll", struct=SimpleNamespace(FirstThunk=0x5000),
                            imports=[SimpleNamespace(name=b"One")])]
        self.pe.get_section_by_rva.return_value.IMAGE_SCN_MEM_WRITE = True
        self.prefix = struct.pack("<5I", 0x4800, 0, 0, 0x4900, 0x5000)
        self.pe.get_data.return_value = self.prefix + bytes(20)
        self.image = bytearray(0xa000)
        self.symbols = ["zeta.dll!Third", "alpha.dll!One", "alpha.dll!Second"]
        struct.pack_into("<5Q", self.image, 0x3000, 1 << 50, 1 << 51, 0, 1 << 52, 0)

    def test_stable_layout_retains_loader_and_uses_new_slots(self):
        before = bytes(self.image)
        slots, blob = _restore_startup_imports(self.pe, self.image, self.symbols, "stable")
        self.assertEqual(self.image, before)
        self.assertEqual(slots["alpha.dll!Second"], 0xa008)
        self.assertEqual(slots["zeta.dll!Third"], 0xa018)
        imp = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
        pos = imp.VirtualAddress - 0xa000
        self.assertEqual(blob[pos:pos+20], self.prefix)
        self.assertEqual(blob[pos+60:pos+80], bytes(20))
        self.assertEqual(struct.unpack_from("<I", blob, pos + 36)[0], 0xa000)

    def test_static_layout_requires_null_terminated_groups(self):
        self.image[0x3010] = 1
        with self.assertRaises(ValueError):
            _restore_startup_imports(self.pe, self.image, self.symbols, "original")
        self.image[0x3010] = 0
        slots, blob = _restore_startup_imports(self.pe, self.image, self.symbols, "original")
        self.assertEqual(slots["alpha.dll!Second"], 0x3008)
        self.assertEqual(struct.unpack_from("<I", blob, 36)[0], 0x3000)
        ilt = struct.unpack_from("<I", blob, 20)[0] - 0xa000
        self.assertEqual(self.image[0x3000:0x3028], blob[ilt:ilt+40])

    def test_existing_idata_builder_keeps_ordinal_and_name(self):
        blob, slots, desc, size, iat, total = build_idata_blob(0x8000, ["foo.dll!A", "foo.dll!ord_3"])
        self.assertEqual((slots["foo.dll!A"], size, iat, total), (0x8000, 40, 0x8000, 24))
        self.assertEqual(struct.unpack_from("<Q", blob, 8)[0], (1 << 63) | 3)
        self.assertEqual(struct.unpack_from("<I", blob, desc - iat + 16)[0], iat)


if __name__ == "__main__":
    unittest.main()

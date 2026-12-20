import lzma
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pefile

from core.pe_utils import inspect_pe, inspect_pe64
from core.rebuilder import build_idata_blob, run_unpack


class InspectionTests(unittest.TestCase):
    def setUp(self):
        self.path = Mock()
        self.path.read_bytes.return_value = b"MZ"
        parser = patch("core.pe_utils.pefile.PE")
        self.pe = parser.start().return_value.__enter__.return_value
        self.addCleanup(parser.stop)
        self.pe.FILE_HEADER.Machine = 0x14C
        self.pe.OPTIONAL_HEADER.Magic = 0x10B
        self.pe.sections = []

    def test_x86_inspection_does_not_enable_x64_execution(self):
        info = inspect_pe(self.path)
        self.assertEqual((info["arch"], info["pointer_size"]), ("x86", 4))
        with self.assertRaisesRegex(ValueError, "requires PE32\\+"):
            inspect_pe64(self.path)

    def test_mismatched_machine_and_magic_are_rejected(self):
        self.pe.OPTIONAL_HEADER.Magic = 0x20B
        with self.assertRaisesRegex(ValueError, "unsupported PE"):
            inspect_pe(self.path)
        self.pe.FILE_HEADER.Machine = 0x8664
        info = inspect_pe64(self.path)
        self.assertEqual((info["arch"], info["pointer_size"]), ("x64", 8))


class PE32ImportTests(unittest.TestCase):
    def test_named_and_ordinal_thunks_across_dlls(self):
        names = ["a.dll!One", "a.dll!ord_5", "b.dll!Two"]
        blob, slots, desc, size, iat, total = build_idata_blob(0x3000, names, pointer_size=4)
        self.assertEqual((size, iat, total), (60, 0x3000, 20))
        self.assertEqual([slots[n] for n in names], [iat, iat + 4, iat + 12])
        first, ordinal, end1, second, end2 = struct.unpack_from("<5I", blob)
        self.assertEqual((ordinal, end1, end2), (0x80000005, 0, 0))
        self.assertEqual(blob[first-iat:first-iat+6], b"\0\0One\0")
        self.assertEqual(blob[second-iat:second-iat+6], b"\0\0Two\0")
        ilt = struct.unpack_from("<I", blob, desc - iat)[0] - iat
        self.assertEqual(blob[ilt:ilt+total], blob[:total])
        self.assertEqual(struct.unpack_from("<I", blob, desc - iat + 36)[0], iat + 12)

    def test_external_iat(self):
        blob, slots, desc, _, iat, size = build_idata_blob(
            0x3000, ["a.dll!ord_9"], first_thunk=0x2000, pointer_size=4)
        self.assertEqual((desc, iat, size, slots["a.dll!ord_9"]), (0x3000, 0x2000, 8, 0x2000))
        ilt, _, _, _, dst = struct.unpack_from("<5I", blob)
        self.assertEqual(dst, iat)
        self.assertEqual(struct.unpack_from("<2I", blob, ilt - desc), (0x80000009, 0))

    def test_invalid_pointer_size(self):
        with self.assertRaises(ValueError):
            build_idata_blob(0x3000, [], pointer_size=2)


class StaticPackTests(unittest.TestCase):
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}]

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.src = Path(folder.name) / "in.exe"
        self.out = Path(folder.name) / "out.exe"
        # Minimal PE32 fixture. Its non-executable payload must never be run.
        buf = bytearray(0x600)
        buf[:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3c, 0x80)
        struct.pack_into("<4sHHIIIHH", buf, 0x80, b"PE\0\0", 0x14c, 3, 0, 0, 0, 224, 0x102)
        opt = 0x98
        struct.pack_into("<H", buf, opt, 0x10b)
        struct.pack_into("<I", buf, opt + 16, 0x3000)
        struct.pack_into("<III", buf, opt + 28, 0x400000, 0x1000, 0x200)
        struct.pack_into("<II", buf, opt + 56, 0x4000, 0x200)
        struct.pack_into("<I", buf, opt + 92, 16)
        for i, (name, flags) in enumerate([(b".code", 0x60000020), (b".data", 0xc0000040),
                                           (b".loader", 0x60000020)]):
            size, ptr = (0x400, 0x200) if i == 2 else (0, 0)
            struct.pack_into("<8sIIIIIIHHI", buf, opt + 224 + i * 40, name,
                             size or 0x101, (i + 1) * 0x1000, size, ptr, 0, 0, 0, 0, flags)
        struct.pack_into("<6I", buf, 0x211, 0x3050, 5, 0x3101, 0x1000, 0x32a0, 0x2000)
        struct.pack_into("<BI", buf, 0x250, 0x5d, 1 << 16)
        for offset, data in [(0x301, b"A" * 512), (0x4a0, bytes(512))]:
            packed = lzma.compress(data, format=lzma.FORMAT_RAW, filters=self.filters)
            buf[offset:offset + len(packed)] = packed
        self.buf = buf
        self.src.write_bytes(buf)

    def test_roundtrip_without_running_target(self):
        with patch("core.rebuilder.trace_unpack_native") as native, patch("core.rebuilder.trace_unpack") as emu:
            result = run_unpack(self.src, self.out, quiet=True)
            native.assert_not_called()
            emu.assert_not_called()
        self.assertEqual(result["status"], "retained_startup")
        self.assertTrue(result["rebuild"]["pack_removed"])
        self.assertEqual(self.src.read_bytes(), self.buf)
        with pefile.PE(data=self.out.read_bytes(), fast_load=True) as pe:
            self.assertTrue(pe.verify_checksum())
            self.assertEqual(pe.OPTIONAL_HEADER.AddressOfEntryPoint, 0x3000)
            self.assertEqual(pe.sections[0].get_data(), b"A" * 512)
            self.assertEqual(pe.sections[1].get_data(), bytes(512))
        for pos in (0x301, 0x4a0):
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=self.filters)
            self.assertEqual(decoder.decompress(self.out.read_bytes()[pos:]), b"")
            self.assertTrue(decoder.eof)
        with self.assertRaisesRegex(ValueError, "no packed"):
            run_unpack(self.out, self.src, quiet=True)
        self.assertEqual(self.src.read_bytes(), self.buf)

    def test_invalid_stream_does_not_replace_output(self):
        self.buf[0x301] = 0xff
        self.src.write_bytes(self.buf)
        self.out.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "LZMA"):
            run_unpack(self.src, self.out, engine="static", quiet=True)
        self.assertEqual(self.out.read_bytes(), b"keep")

    def test_reject_duplicate_destinations(self):
        struct.pack_into("<I", self.buf, 0x225, 0x1000)
        self.src.write_bytes(self.buf)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            run_unpack(self.src, self.out, quiet=True)
        self.assertFalse(self.out.exists())

    def test_reject_oversized_stream(self):
        packed = lzma.compress(b"A" * 513, format=lzma.FORMAT_RAW, filters=self.filters)
        self.buf[0x301:0x301 + len(packed)] = packed
        self.src.write_bytes(self.buf)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            run_unpack(self.src, self.out, quiet=True)

    def test_reject_truncated_loader(self):
        self.src.write_bytes(self.buf[:-1])
        with self.assertRaisesRegex(ValueError, "truncated"):
            run_unpack(self.src, self.out, quiet=True)

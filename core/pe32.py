"""Static PE32 Pack extraction for the section table used by VMProtect 3.5."""

import lzma
import struct

from .pe_utils import align_up


_RECORD = struct.Struct("<II")
_PROPERTIES_SIZE = 5
_MAX_OUTPUT = 512 * 1024 * 1024


def _find_regions(raw, pe):
    # The first PACKER_INFO contains the LZMA properties RVA and size.
    # Subsequent records pair compressed stream RVAs with destination RVAs.
    opt = pe.OPTIONAL_HEADER
    ep = pe.get_section_by_rva(opt.AddressOfEntryPoint)
    targets = {s.VirtualAddress: s for s in pe.sections
               if not s.SizeOfRawData and s.Misc_VirtualSize and s.VirtualAddress}
    if not targets or ep is None or not ep.SizeOfRawData:
        raise ValueError("no packed PE32 sections found")
    start = ep.PointerToRawData
    end = start + ep.SizeOfRawData
    if start < opt.SizeOfHeaders or end > len(raw):
        raise ValueError("truncated PE32 loader section")
    delta = start - ep.VirtualAddress
    marker = struct.pack("<I", _PROPERTIES_SIZE)
    found = None
    pos = start + 3
    while (pos := raw.find(marker, pos + 1, end)) >= 0:
        table = pos - 4
        props = struct.unpack_from("<I", raw, table)[0] + delta
        if not start <= props <= end - _PROPERTIES_SIZE:
            continue
        cursor = table + _RECORD.size
        regions = []
        seen = set()
        while cursor + _RECORD.size <= end:
            source, dest = _RECORD.unpack_from(raw, cursor)
            if dest not in targets:
                break
            if dest in seen or not start <= source + delta < end:
                raise ValueError("invalid or duplicate PE32 Pack region")
            regions.append((source + delta, targets[dest]))
            seen.add(dest)
            cursor += _RECORD.size
        if not any(s.IMAGE_SCN_MEM_EXECUTE for _, s in regions):
            continue
        if any(rva not in seen and (s.IMAGE_SCN_CNT_CODE or s.IMAGE_SCN_CNT_INITIALIZED_DATA)
               for rva, s in targets.items()):
            raise ValueError("incomplete PE32 Pack table")
        if found is not None:
            raise ValueError("ambiguous PE32 Pack table")
        found = (props, table, cursor, regions, end)
    if found is None:
        raise ValueError("no supported PE32 Pack table found")
    return found


def _decode(raw, start, end, filters, limit):
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    output = bytearray()
    pos = start
    while pos < end and not decoder.eof:
        stop = min(pos + 65536, end)
        output.extend(decoder.decompress(raw[pos:stop], max_length=limit + 1 - len(output)))
        if len(output) > limit:
            raise ValueError("PE32 Pack region exceeds its destination section")
        pos = stop
    if not decoder.eof or not output:
        raise ValueError("empty or truncated PE32 Pack region")
    return bytes(output), pos - len(decoder.unused_data)


def extract_sections(raw, pe):
    """Return original pre-relocation section data and the consumed file ranges."""
    opt = pe.OPTIONAL_HEADER
    if (pe.FILE_HEADER.Machine, opt.Magic) != (0x14c, 0x10b):
        raise ValueError("the PE32 Pack reader requires an x86 image")
    props, table, table_end, regions, end = _find_regions(raw, pe)
    value, dictionary = struct.unpack_from("<BI", raw, props)
    lc, lp, pb = value % 9, (value // 9) % 5, value // 45
    if lc + lp > 4 or pb > 4 or not 4096 <= dictionary <= 64 * 1024 * 1024:
        raise ValueError("unsupported PE32 LZMA properties")
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": lc, "lp": lp, "pb": pb}]
    if any(a <= 0 or a & (a - 1) for a in (opt.FileAlignment, opt.SectionAlignment)):
        raise ValueError("invalid PE32 section alignment")
    # The retained startup routine still iterates the original records. An
    # empty LZMA stream consumes no section data and writes zero output bytes.
    empty = lzma.compress(b"", format=lzma.FORMAT_RAW, filters=[dict(filters[0], dict_size=4096)])
    ranges = [(table, table_end), (props, props + _PROPERTIES_SIZE)]
    sections, streams = {}, []
    remaining = _MAX_OUTPUT
    for source, section in regions:
        rva = section.VirtualAddress
        limit = align_up(section.Misc_VirtualSize, opt.FileAlignment)
        next_rva = min((s.VirtualAddress for s in pe.sections if s.VirtualAddress > rva),
                       default=opt.SizeOfImage)
        if limit > remaining or rva + limit > min(next_rva, opt.SizeOfImage):
            raise ValueError("invalid PE32 Pack output size")
        try:
            data, stop = _decode(raw, source, end, filters, limit)
        except lzma.LZMAError as err:
            raise ValueError(f"invalid PE32 LZMA stream for RVA {rva:#x}") from err
        if len(data) % opt.FileAlignment or stop - source < len(empty):
            raise ValueError(f"invalid PE32 Pack section length at RVA {rva:#x}")
        if any(source < hi and lo < stop for lo, hi in ranges):
            raise ValueError("overlapping PE32 Pack records")
        ranges.append((source, stop))
        remaining -= len(data)
        sections[rva] = data
        streams.append((source, stop))
    return sections, streams, empty

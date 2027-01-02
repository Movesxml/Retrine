#!/usr/bin/env python3
"""Verify that the built Retrine dylib exports Pixie's dynamically resolved settings API."""
from pathlib import Path
import re
import struct
import subprocess
import sys

SOURCE = Path(__file__).resolve().parents[1] / "NativeDownloads/src"

LC_SYMTAB = 0x2
N_STAB = 0xE0
N_TYPE = 0x0E
N_UNDF = 0x0
N_EXT = 0x01


def images(data, start, end):
    """Yield the thin Mach-O slices in one file, including fat/universal binaries."""
    if end - start < 4:
        raise ValueError("truncated Mach-O magic")
    magic = data[start:start + 4]
    if magic == b"\xcf\xfa\xed\xfe":
        yield start, end, "<", 64
    elif magic == b"\xce\xfa\xed\xfe":
        yield start, end, "<", 32
    elif magic == b"\xfe\xed\xfa\xcf":
        yield start, end, ">", 64
    elif magic == b"\xfe\xed\xfa\xce":
        yield start, end, ">", 32
    elif magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        wide = magic == b"\xca\xfe\xba\xbf"
        count = struct.unpack_from(">I", data, start + 4)[0]
        pos = start + 8
        for _ in range(count):
            if wide:
                _, _, offset, size, _, _ = struct.unpack_from(">IIQQII", data, pos)
                pos += 32
            else:
                _, _, offset, size, _ = struct.unpack_from(">IIIII", data, pos)
                pos += 20
            if size == 0 or pos > end or start + offset + size > end:
                raise ValueError("Mach-O slice outside the file")
            yield from images(data, start + offset, start + offset + size)
    else:
        raise ValueError("not a Mach-O file")


def macho_exports(data):
    """Read external, defined symbol names without macOS-only tools."""
    names = set()
    for offset, end, endian, bits in images(data, 0, len(data)):
        if end - offset < (32 if bits == 64 else 28):
            raise ValueError("truncated Mach-O header")
        _, _, _, _, command_count, command_bytes, _ = struct.unpack_from(endian + "7I", data, offset)
        pos = offset + (32 if bits == 64 else 28)
        commands_end = pos + command_bytes
        if commands_end > end:
            raise ValueError("Mach-O load commands outside the image")
        for _ in range(command_count):
            if pos + 8 > commands_end:
                raise ValueError("truncated Mach-O load command")
            command, length = struct.unpack_from(endian + "II", data, pos)
            if length < 8 or pos + length > commands_end:
                raise ValueError("invalid Mach-O load command length")
            if command == LC_SYMTAB:
                if length < 24:
                    raise ValueError("truncated LC_SYMTAB")
                symoff, count, stroff, strsize = struct.unpack_from(endian + "4I", data, pos + 8)
                entry_size = 16 if bits == 64 else 12
                if offset + symoff + count * entry_size > end or offset + stroff + strsize > end:
                    raise ValueError("Mach-O symbol table outside the image")
                for i in range(count):
                    entry = offset + symoff + i * entry_size
                    if bits == 64:
                        strx, kind, _, _, _ = struct.unpack_from(endian + "IBBHQ", data, entry)
                    else:
                        strx, kind, _, _, _ = struct.unpack_from(endian + "IBBHI", data, entry)
                    if kind & N_STAB or not kind & N_EXT or (kind & N_TYPE) == N_UNDF:
                        continue
                    strings_end = offset + stroff + strsize
                    name_start = offset + stroff + strx
                    name_end = data.find(b"\0", name_start, strings_end)
                    if name_start >= strings_end or name_end < 0:
                        raise ValueError("Mach-O symbol name outside the string table")
                    name = data[name_start:name_end].decode("utf-8", "replace")
                    names.add(name[1:] if name.startswith("_") else name)
            pos += length
    return names


def exports(dylib):
    if sys.platform == "darwin":
        output = subprocess.check_output(["xcrun", "nm", "-gU", dylib], text=True)
        return {line.split()[-1][1:] for line in output.splitlines() if line.strip()}
    return macho_exports(Path(dylib).read_bytes())


def imports():
    header = (SOURCE / "UI/RetrineLook.h").read_text()
    look = set(re.findall(r"^\s+(?:X\([^,]+,\s*|N\()(SG\w+)", header, re.M))
    source = "\n".join(p.read_text() for p in SOURCE.rglob("*.[hm]"))
    others = set(re.findall(r'dlsym\(RTLD_DEFAULT,\s*"(SG\w+)"\)', source))
    if not look or not others:
        sys.exit(f"check-pixie: cannot read symbol names from {SOURCE}")
    return look | others


def main(dylib):
    required = imports()
    missing = required - exports(dylib)
    if missing:
        sys.exit("Missing Retrine exports for Pixie: " + ", ".join(sorted(missing)))
    strings = subprocess.check_output(["strings", "-a", "-n", "4", dylib], text=True)
    missing = {"Retrine", "page.mod"} - set(strings.splitlines())
    if missing:
        sys.exit("Missing Mod Settings anchors for Pixie: " + ", ".join(sorted(missing)))
    print(f"    Pixie: {len(required)} exports and Mod Settings anchors found in the tweak")


if __name__ == "__main__":
    main(sys.argv[1])

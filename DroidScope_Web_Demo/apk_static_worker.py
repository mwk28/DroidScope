"""Short-lived APK static analysis helper for DroidScope.

Called as a subprocess by DroidScope_Fast_apk_scanner.py, NEVER executes APK code.
Only reads the manifest and DEX method-reference tables. stdout is JSON.
"""
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

MAX_APK_BYTES = 40 * 1024 * 1024
MAX_UNPACKED_BYTES = 250 * 1024 * 1024
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_ZIP_ENTRIES = 20_000
DEX_NAME = re.compile(r"^classes(?:[0-9]+)?\.dex$")


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def checked_table(data, count, offset, width, maximum):
    if count > maximum or offset < 0 or offset + count * width > len(data):
        raise ValueError("Malformed or oversized DEX ID table")


def dex_method_references(dex, wanted=None):
    """Read DEX method_id rows, without expensive cross-reference construction.

    Method IDs include references/declarations, not proof that a call actually
    executes. Intended for experimental feature matching only.
    """
    if len(dex) < 112 or not dex.startswith(b"dex\n"):
        raise ValueError("Unsupported or malformed DEX format")
    string_count, string_off = u32(dex, 0x38), u32(dex, 0x3C)
    type_count, type_off = u32(dex, 0x40), u32(dex, 0x44)
    method_count, method_off = u32(dex, 0x58), u32(dex, 0x5C)
    checked_table(dex, string_count, string_off, 4, 600_000)
    checked_table(dex, type_count, type_off, 4, 100_000)
    checked_table(dex, method_count, method_off, 8, 600_000)

    string_cache = {}

    def read_string(idx):
        if idx >= string_count:
            raise ValueError("Invalid DEX string index")
        if idx not in string_cache:
            pos = u32(dex, string_off + 4 * idx)
            # Skip 1-5 bytes of ULEB128 length field
            for _ in range(5):
                if pos >= len(dex):
                    raise ValueError("Malformed DEX string")
                byte = dex[pos]
                pos += 1
                if byte < 128:
                    break
            else:
                raise ValueError("Invalid DEX string length")
            end = dex.find(b"\0", pos, min(len(dex), pos + 512))
            if end < 0:
                raise ValueError("Unterminated/oversized DEX identifier")
            string_cache[idx] = dex[pos:end].decode("utf-8", errors="replace")
        return string_cache[idx]

    type_cache = {}

    def read_type(idx):
        if idx >= type_count:
            raise ValueError("Invalid DEX type index")
        if idx not in type_cache:
            type_cache[idx] = read_string(u32(dex, type_off + 4 * idx))
        return type_cache[idx]

    wanted = set(wanted) if wanted is not None else None
    wanted_classes = {s.split("->", 1)[0] for s in wanted} if wanted else None
    methods = set()
    for pos in range(method_off, method_off + 8 * method_count, 8):
        cls_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", dex, pos)
        cls = read_type(cls_idx)
        # Skip irrelevant classes before decoding method names (fast path).
        if not cls.startswith("L") or (wanted_classes is not None and cls not in wanted_classes):
            continue
        name = read_string(name_idx)
        reference = cls + "->" + name
        if wanted is None or reference in wanted:
            methods.add(reference)
    return methods


def analyze(path, wanted):
    if path.stat().st_size > MAX_APK_BYTES:
        raise ValueError("APK exceeds 40 MB")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise ValueError("APK has too many archive entries")
        if sum(e.file_size for e in entries) > MAX_UNPACKED_BYTES:
            raise ValueError("APK expands beyond 250 MB limit")
        names = set(archive.namelist())
        if "AndroidManifest.xml" not in names:
            raise ValueError("AndroidManifest.xml missing")
        dex_names = [name for name in names if DEX_NAME.fullmatch(name)]
        if not dex_names:
            raise ValueError("No classes.dex found")

        # Manifest-only metadata extraction is much quicker than AnalyzeAPK().
        from androguard.core.apk import APK
        apk = APK(str(path))
        package = apk.get_package()
        if not package:
            raise ValueError("Could not parse Android package name")
        perms = sorted({p.rsplit(".", 1)[-1] for p in apk.get_permissions()})

        # AMTSO's harmless test APK is recognized as a separate simulated test.
        # Avoid DEX parsing entirely for this package (fast path).
        if package == "com.amtso.mobiletestfile":
            return {"package": package, "permissions": perms,
                    "api_calls": [], "dex_complete": True}

        dex_size = sum(archive.getinfo(name).file_size for name in dex_names)
        if dex_size > MAX_DEX_BYTES:
            return {"package": package, "permissions": perms,
                    "api_calls": [], "dex_complete": False}

        methods = set()
        try:
            for name in sorted(dex_names):
                methods.update(dex_method_references(archive.read(name), wanted))
        except (ValueError, struct.error):
            return {"package": package, "permissions": perms,
                    "api_calls": [], "dex_complete": False}
        return {"package": package, "permissions": perms,
                "api_calls": sorted(methods), "dex_complete": True}


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: apk_static_worker.py PATH_TO_APK WANTED_API_JSON")
    try:
        wanted = json.loads(sys.argv[2])
        if (not isinstance(wanted, list) or len(wanted) > 100
                or any(not isinstance(x, str) or len(x) > 512 for x in wanted)):
            raise ValueError("Invalid feature schema arguments")
        result = analyze(Path(sys.argv[1]), set(wanted))
        print(json.dumps(result, separators=(",", ":")))
    except Exception as error:
        print(json.dumps({"error": str(error)}))


if __name__ == "__main__":
    main()

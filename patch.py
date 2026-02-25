#!/usr/bin/env python3
"""
Paste Binary Patcher

Three modifications applied to the arm64 slice:

  Patch 1: applicationShouldHandleReopen:hasVisibleWindows:
    NOP the b.ne that gates on isInitialized.
    Effect: Dock-click ALWAYS creates MainWindowController + shows main window.

  Patch 2: AppDelegate.init
    Replace adrp+ldr+strb_wzr (isInitialized=0) with mov+mov+strb_w9 (isInitialized=1).
    Effect: isInitialized starts as YES, so Patch 1 works on first reopen.

  Patch 3: LC_LOAD_DYLIB injection
    Inject a CKContainer stub dylib into the Mach-O load commands.
    Effect: Prevents CloudKit assertion crashes after Hardened Runtime removal.

Usage:
    python3 patch.py [/path/to/Paste.app]

    If no path given, defaults to /Applications/Paste.app.
    Creates a patched copy at /tmp/Paste_patched.app, re-signs it, and
    provides a one-liner to launch + trigger the main window.
"""

import sys
import os
import struct
import shutil
import subprocess
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# ── Patch definitions ──────────────────────────────────────────

# Virtual addresses (from Ghidra, arm64 slice with base 0x100000000)
TEXT_VMADDR = 0x100000000

PATCHES = [
    {
        "name": "NOP b.ne in applicationShouldHandleReopen:",
        "va": 0x10007b3a8,
        "original": bytes.fromhex("81020054"),       # b.ne +0x50
        "patched":  bytes.fromhex("1f2003d5"),       # nop
    },
    {
        "name": "isInitialized = 1 in AppDelegate.init",
        "va": 0x10007bc48,
        # adrp x8, 0x1007e3000; ldr x8, [x8, #0xeb0]; strb wzr, [x19, x8]
        "original": bytes.fromhex("483b0090085947f97f6a2838"),
        # mov w8, #80; mov w9, #1; strb w9, [x19, x8]
        "patched":  bytes.fromhex("080a805229008052696a2838"),
    },
]

# Dylib path inside the app bundle (relative to executable)
DYLIB_INSTALL_NAME = "@executable_path/../Frameworks/ck_stub.dylib"

ENTITLEMENTS_PLIST = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
"""


# ── Mach-O helpers ────────────────────────────────────────────

def find_arm64_offset(data):
    """Find the arm64 slice offset in a fat Mach-O binary."""
    magic = struct.unpack(">I", data[:4])[0]

    # Thin arm64 binary
    if magic == 0xFEEDFACF:
        cpu, = struct.unpack("<I", data[4:8])
        if cpu == 0x0100000C:  # CPU_TYPE_ARM64
            return 0
        else:
            print(f"  ERROR: Thin binary is not arm64 (cputype=0x{cpu:x})")
            return None

    # Fat binary
    if magic not in (0xCAFEBABE, 0xBEBAFECA):
        print(f"  ERROR: Not a Mach-O binary (magic=0x{magic:x})")
        return None

    narch = struct.unpack(">I", data[4:8])[0]
    for i in range(narch):
        off = 8 + i * 20
        cpu, sub, foff, fsize, align = struct.unpack(">IIIII", data[off:off+20])
        if cpu == 0x0100000C:  # CPU_TYPE_ARM64
            return foff

    print("  ERROR: No arm64 slice found in fat binary")
    return None


def verify_text_segment(data, arm64_off):
    """Verify __TEXT segment vmaddr matches our assumption."""
    magic, = struct.unpack("<I", data[arm64_off:arm64_off+4])
    if magic != 0xFEEDFACF:
        return False

    ncmds, = struct.unpack("<I", data[arm64_off+16:arm64_off+20])
    pos = arm64_off + 32  # skip mach_header_64

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[pos:pos+8])
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[pos+8:pos+24].split(b'\x00')[0].decode()
            vmaddr, = struct.unpack("<Q", data[pos+24:pos+32])
            if segname == "__TEXT":
                if vmaddr != TEXT_VMADDR:
                    print(f"  WARNING: __TEXT vmaddr=0x{vmaddr:x}, "
                          f"expected 0x{TEXT_VMADDR:x}")
                    return False
                return True
        pos += cmdsize

    return False


def inject_load_dylib(data, arm64_off, dylib_path):
    """Inject LC_LOAD_DYLIB into the arm64 slice's load commands.

    Writes a new LC_LOAD_DYLIB entry into the null padding between the
    end of existing load commands and the first section data.
    Returns (success: bool, message: str).
    """
    # Read header fields
    ncmds = struct.unpack_from("<I", data, arm64_off + 16)[0]
    sizeofcmds = struct.unpack_from("<I", data, arm64_off + 20)[0]

    header_size = 32  # sizeof(mach_header_64)
    lc_end_off = arm64_off + header_size + sizeofcmds

    # Build the LC_LOAD_DYLIB payload
    # struct dylib_command { uint32_t cmd, cmdsize; struct dylib { ... }; }
    # struct dylib { uint32_t name_offset, timestamp, current_version, compat; }
    path_bytes = dylib_path.encode('utf-8') + b'\x00'
    name_offset = 24  # fixed: 6 uint32_t fields before path string
    lc_size = (name_offset + len(path_bytes) + 7) & ~7  # align to 8

    # Verify there's enough null padding
    padding = data[lc_end_off:lc_end_off + lc_size]
    if len(padding) < lc_size:
        return False, "Not enough space after load commands"
    if any(b != 0 for b in padding):
        return False, (f"Non-null bytes in padding at offset "
                       f"0x{lc_end_off:x}..0x{lc_end_off+lc_size:x}")

    # Build the load command
    lc = bytearray(lc_size)
    struct.pack_into("<I", lc, 0, 0xC)          # cmd = LC_LOAD_DYLIB
    struct.pack_into("<I", lc, 4, lc_size)       # cmdsize
    struct.pack_into("<I", lc, 8, name_offset)   # dylib.name.offset
    struct.pack_into("<I", lc, 12, 0)            # dylib.timestamp
    struct.pack_into("<I", lc, 16, 0x10000)      # dylib.current_version (1.0.0)
    struct.pack_into("<I", lc, 20, 0x10000)      # dylib.compatibility_version
    lc[name_offset:name_offset + len(path_bytes)] = path_bytes

    # Write LC at end of existing load commands
    data[lc_end_off:lc_end_off + lc_size] = lc

    # Update mach_header_64: ncmds += 1, sizeofcmds += lc_size
    struct.pack_into("<I", data, arm64_off + 16, ncmds + 1)
    struct.pack_into("<I", data, arm64_off + 20, sizeofcmds + lc_size)

    return True, (f"Injected LC_LOAD_DYLIB ({lc_size} bytes): "
                  f"{dylib_path}")


# ── Core patching ─────────────────────────────────────────────

def apply_patches(binary_path):
    """Read binary, apply byte patches + LC injection, write back."""
    print(f"\n  Reading: {binary_path}")
    with open(binary_path, "rb") as f:
        data = bytearray(f.read())

    print(f"  Binary size: {len(data):,} bytes")

    # Find arm64 slice
    arm64_off = find_arm64_offset(data)
    if arm64_off is None:
        return False
    print(f"  arm64 slice at file offset: 0x{arm64_off:x}")

    # Verify __TEXT segment
    if not verify_text_segment(data, arm64_off):
        print("  WARNING: Could not verify __TEXT segment. Proceeding anyway.")

    # Apply byte patches
    all_ok = True
    for patch in PATCHES:
        file_off = arm64_off + (patch["va"] - TEXT_VMADDR)
        size = len(patch["original"])

        actual = bytes(data[file_off:file_off + size])
        if actual != patch["original"]:
            print(f"\n  FAIL: {patch['name']}")
            print(f"    VA: 0x{patch['va']:x}  File offset: 0x{file_off:x}")
            print(f"    Expected: {patch['original'].hex()}")
            print(f"    Actual:   {actual.hex()}")
            all_ok = False
            continue

        data[file_off:file_off + size] = patch["patched"]
        print(f"\n  PATCH: {patch['name']}")
        print(f"    VA: 0x{patch['va']:x}  File offset: 0x{file_off:x}")
        print(f"    {patch['original'].hex()} -> {patch['patched'].hex()}")

    if not all_ok:
        print("\n  Some byte patches failed verification. Aborting.")
        return False

    # Inject LC_LOAD_DYLIB for ck_stub.dylib
    ok, msg = inject_load_dylib(data, arm64_off, DYLIB_INSTALL_NAME)
    if not ok:
        print(f"\n  FAIL: LC injection: {msg}")
        return False
    print(f"\n  LC_INJECT: {msg}")

    # Write patched binary
    print(f"\n  Writing: {binary_path}")
    with open(binary_path, "wb") as f:
        f.write(data)
    os.chmod(binary_path, 0o755)

    print("  All patches applied successfully.")
    return True


def compile_ck_stub(output_path):
    """Compile ck_stub.m into a dylib with the correct install name."""
    source = os.path.join(SCRIPT_DIR, "ck_stub.m")
    if not os.path.isfile(source):
        print(f"  ERROR: {source} not found")
        return False

    result = subprocess.run(
        ["clang", "-dynamiclib",
         "-framework", "Foundation", "-framework", "AppKit",
         "-framework", "CloudKit",
         "-lobjc",
         "-Wl,-U,_swift_allocObject",
         "-arch", "arm64",
         "-install_name", DYLIB_INSTALL_NAME,
         "-o", output_path,
         source],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"  clang error: {result.stderr}")
        return False

    print(f"  Compiled: {output_path}")
    return True


def resign_app(app_path):
    """Re-sign app ad-hoc with entitlements (no Hardened Runtime)."""
    ent_fd, ent_path = tempfile.mkstemp(suffix=".plist")
    try:
        with os.fdopen(ent_fd, "w") as f:
            f.write(ENTITLEMENTS_PLIST)

        subprocess.run(["codesign", "--remove-signature", app_path],
                       capture_output=True)
        result = subprocess.run(
            ["codesign", "--force", "--deep", "--sign", "-",
             "--entitlements", ent_path, app_path],
            capture_output=True, text=True
        )
        if result.returncode != 0:
            print(f"  codesign error: {result.stderr}")
            return False
    finally:
        os.unlink(ent_path)

    # Verify
    verify = subprocess.run(
        ["codesign", "-dvv", app_path],
        capture_output=True, text=True
    )
    if "runtime" in verify.stderr:
        print("  WARNING: Hardened runtime may still be present")
    else:
        print("  Signed (ad-hoc, entitlements applied, no hardened runtime)")
    return True


# ── Main ──────────────────────────────────────────────────────

def main():
    src_app = sys.argv[1] if len(sys.argv) > 1 else "/Applications/Paste.app"
    dst_app = "/tmp/Paste_patched.app"
    dst_bin = os.path.join(dst_app, "Contents/MacOS/Paste")
    dst_frameworks = os.path.join(dst_app, "Contents/Frameworks")
    dst_dylib = os.path.join(dst_frameworks, "ck_stub.dylib")

    print("=" * 60)
    print("  Paste Binary Patcher")
    print("=" * 60)

    if not os.path.isdir(src_app):
        print(f"\n  ERROR: {src_app} not found.")
        print("  Usage: python3 patch.py [/path/to/Paste.app]")
        sys.exit(1)

    # Step 1: Copy app bundle
    print(f"\n[1/5] Copying {src_app} -> {dst_app}")
    if os.path.exists(dst_app):
        shutil.rmtree(dst_app)
    shutil.copytree(src_app, dst_app, symlinks=True)
    print("  Done.")

    # Step 2: Remove quarantine
    print("\n[2/5] Removing quarantine attributes")
    subprocess.run(["xattr", "-cr", dst_app], capture_output=True)
    print("  Done.")

    # Step 3: Compile CKContainer stub dylib
    print("\n[3/5] Compiling CKContainer stub dylib")
    os.makedirs(dst_frameworks, exist_ok=True)
    if not compile_ck_stub(dst_dylib):
        print("\n  Compilation failed!")
        sys.exit(1)

    # Step 4: Apply binary patches + LC_LOAD_DYLIB injection
    print("\n[4/5] Patching binary (byte patches + LC injection)")
    if not apply_patches(dst_bin):
        print("\n  Patching failed!")
        sys.exit(1)

    # Step 5: Re-sign
    print("\n[5/5] Re-signing (ad-hoc, with entitlements)")
    if not resign_app(dst_app):
        print("\n  Signing failed!")
        sys.exit(1)

    # Results
    print("\n" + "=" * 60)
    print("  PATCHING COMPLETE")
    print("=" * 60)
    print(f"""
  Patched app: {dst_app}

  Modifications:
    1. applicationShouldHandleReopen: always shows main window (NOP b.ne)
    2. AppDelegate.isInitialized defaults to YES (mov w8,#80; mov w9,#1)
    3. CKContainer stub dylib injected (prevents CloudKit crashes)

  To run:
    {dst_app}/Contents/MacOS/Paste &
    sleep 3 && open {dst_app}

  One-liner (launch + auto-trigger main window):
    {dst_app}/Contents/MacOS/Paste & sleep 3 && open {dst_app}

  The 'open' command triggers applicationShouldHandleReopen:
  which now unconditionally creates MainWindowController and
  shows the main window.
""")


if __name__ == "__main__":
    main()

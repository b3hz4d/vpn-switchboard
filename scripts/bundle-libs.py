#!/usr/bin/python3 -I
"""Copy the Homebrew libraries a program needs into a folder beside it.

    bundle-libs.py <lib-dir> <executable>... [--add <program>]...

The helper runs as root. Libraries it loads from Homebrew (/opt/homebrew) can be changed by
any program running as the user, which would then run as root, so the helper and the
programs it starts (openvpn) load copies instead: the installer puts <lib-dir> beside the
helper, owned by root.

Each <executable> keeps its place and gets its libraries from <lib-dir> (which must be
beside it); each --add program is copied into <lib-dir> itself.
"""
import os
import re
import shutil
import subprocess
import sys

SYSTEM = ("/usr/lib/", "/System/")


def deps(path):
    out = subprocess.run(["otool", "-L", path], capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()[1:]
    result = []
    for line in lines:
        name = line.strip().split(" (compatibility")[0].strip()
        if name and not name.startswith(SYSTEM):
            result.append(name)
    return result


def own_id(path):
    out = subprocess.run(["otool", "-D", path], capture_output=True, text=True).stdout.splitlines()
    return out[1].strip() if len(out) > 1 else ""


def resolve(name, loader):
    if name.startswith("@loader_path/"):
        return os.path.realpath(os.path.join(os.path.dirname(loader), name[len("@loader_path/"):]))
    if name.startswith("@rpath/"):
        for base in ("/opt/homebrew/lib", "/usr/local/lib"):
            p = os.path.join(base, name[len("@rpath/"):])
            if os.path.exists(p):
                return os.path.realpath(p)
        raise SystemExit(f"can't find {name} (needed by {loader})")
    return os.path.realpath(name)


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        raise SystemExit(__doc__)
    libdir = os.path.abspath(args[0])
    executables, added = [], []
    i = 1
    while i < len(args):
        if args[i] == "--add":
            added.append(args[i + 1])
            i += 2
        else:
            executables.append(os.path.abspath(args[i]))
            i += 1
    os.makedirs(libdir, exist_ok=True)

    origins = {}  # file in libdir → where it was copied from (a Homebrew Cellar path)
    for prog in added:
        dest = os.path.join(libdir, os.path.basename(prog))
        shutil.copy2(os.path.realpath(prog), dest)
        os.chmod(dest, 0o755)
        origins[dest] = os.path.realpath(prog)
        executables.append(dest)

    # Copy every library, following their own dependencies.
    copied = {}  # install name → file in libdir
    queue = list(executables)
    while queue:
        path = queue.pop()
        for name in deps(path):
            if name == own_id(path):
                continue
            base = os.path.basename(name)
            dest = os.path.join(libdir, base)
            if name not in copied:
                if not os.path.exists(dest):
                    src = resolve(name, path)
                    shutil.copy2(src, dest)
                    os.chmod(dest, 0o644)
                    origins[dest] = src
                    queue.append(dest)
                copied[name] = dest

    # Point everything at the copies, relative to whoever loads them.
    files = executables + sorted(set(copied.values()))
    for path in files:
        here = os.path.dirname(path)
        cmd = ["install_name_tool"]
        if path.endswith(".dylib"):
            cmd += ["-id", "@loader_path/" + os.path.basename(path)]
        for name in deps(path):
            if name in copied:
                rel = os.path.relpath(copied[name], here)
                cmd += ["-change", name, "@loader_path/" + rel]
        if len(cmd) > 1:
            subprocess.run(cmd + [path], check=True, capture_output=True)
    sign = os.environ.get("SIGN_IDENTITY", "-") or "-"
    for path in files:
        # A real identity (Developer ID) also needs the hardened runtime and a secure
        # timestamp for notarization; ad hoc signing can't have a timestamp.
        extra = ["--options", "runtime", "--timestamp"] if sign != "-" else []
        subprocess.run(["codesign", "--force", "--sign", sign, *extra, path], check=True, capture_output=True)

    # Nothing may still point into Homebrew.
    for path in files:
        for name in deps(path):
            if name.startswith(("/opt/homebrew", "/usr/local")):
                raise SystemExit(f"{path} still loads {name}")
    write_notices(libdir, origins)
    print(f"bundled {len(copied)} libraries into {libdir}")


def write_notices(libdir, origins):
    """Beside <lib-dir>: third-party.txt (each bundled file's package and version) and
    ThirdPartyLicenses/<package>/ with each package's license files, which the LGPL and GPL
    ask to ship along. The release attaches the packages' sources too."""
    resources = os.path.dirname(libdir)
    packages = {}
    lines = []
    for dest, src in sorted(origins.items()):
        m = re.search(r"/Cellar/([^/]+)/([^/]+)/", src)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        packages[name] = os.path.join(src[: m.end()])
        lines.append(f"{name}\t{version}\t{os.path.basename(dest)}")
    with open(os.path.join(resources, "third-party.txt"), "w") as f:
        f.write("# package\tversion\tfile (Homebrew builds, unmodified)\n" + "\n".join(lines) + "\n")
    licenses = os.path.join(resources, "ThirdPartyLicenses")
    shutil.rmtree(licenses, ignore_errors=True)
    for name, cellar in sorted(packages.items()):
        out = os.path.join(licenses, name)
        for entry in sorted(os.listdir(cellar)):
            if re.match(r"(?i)^(copying|license|licence|notice|copyright|lgpl|gpl)", entry) and os.path.isfile(os.path.join(cellar, entry)):
                os.makedirs(out, exist_ok=True)
                shutil.copy2(os.path.join(cellar, entry), os.path.join(out, entry))


if __name__ == "__main__":
    main()

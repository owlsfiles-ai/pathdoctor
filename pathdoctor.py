#!/usr/bin/env python3
"""pathdoctor — why does my shell run THAT program? Read-only PATH triage.

AI-generated, human-reviewed. Never executes anything found on PATH,
never writes, never needs sudo.

Checks each PATH entry (empty=cwd, relative, unexpanded ~/$, duplicate,
missing, not-a-directory, unsearchable, world/group-writable) and reports
executable names shadowed by an earlier directory.
"""
import argparse
import json
import os
import re
import stat
import sys

VERSION = "0.1.2"
MAX_SCAN_PER_DIR = 20000
MAX_SCAN_TOTAL = 200000

def _safe(text):
    """Escape control/bidi/surrogate chars for terminal display."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            out.append("\\ufffd")
        elif o < 0x20 or o == 0x7f or o in (0x202a,0x202b,0x202c,0x202d,0x202e,0x2066,0x2067,0x2068,0x2069):
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out)

def _jsonable(obj):
    if isinstance(obj, str):
        return "".join("\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c for c in obj)
    if isinstance(obj, dict):
        return {_jsonable(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    return obj


def audit(path_value, home=None):
    home = home or os.path.expanduser("~")
    findings = []  # dicts: severity, code, entry, detail
    entries = path_value.split(os.pathsep)
    seen = {}       # literal entry -> first index
    seen_real = {}  # realpath -> first index
    usable = []     # (index, entry) dirs that exist and are searchable

    def add(sev, code, entry, detail):
        findings.append({"severity": sev, "code": code,
                         "entry": entry, "detail": detail})

    usable_real = set()
    def maybe_scan(i, entry, fs_path):
        try:
            if os.path.isdir(fs_path) and os.access(fs_path, os.X_OK):
                real = os.path.realpath(fs_path)
                if real not in usable_real:
                    usable_real.add(real)
                    usable.append((i, entry, fs_path))
        except OSError:
            pass

    for i, entry in enumerate(entries):
        if entry == "":
            add("error", "empty-entry", entry,
                "empty entry means current directory is searched "
                "(any folder you cd into can hijack commands)")
            maybe_scan(i, entry, ".")
            continue
        if entry == "." or entry.startswith("./") or entry.startswith("../"):
            add("error", "relative-entry", entry,
                "relative entry: commands resolve against wherever you "
                "happen to be; use an absolute path")
            maybe_scan(i, entry, entry)
            continue
        if entry.startswith("~"):
            if os.path.isdir(entry):
                add("warn", "literal-tilde-dir", entry,
                    "a directory literally named like this exists "
                    "relative to cwd, so it resolves — but it looks "
                    "like an unexpanded ~ (quoted PATH assignment?)")
                maybe_scan(i, entry, entry)
            else:
                add("error", "unexpanded-tilde", entry,
                    "shell did not expand ~ (quoted PATH assignment?); "
                    "this entry never matches a real directory")
            continue
        if "$" in entry and not os.path.isdir(entry):
            add("error", "unexpanded-variable", entry,
                "contains a literal $ variable; the shell never expanded "
                "it, so this entry is dead")
            continue
        if "$" in entry:
            add("warn", "literal-dollar-dir", entry,
                "directory with a literal $ in its name exists and is "
                "used as-is; if you meant a variable, the shell never "
                "expanded it")
        if not os.path.isabs(entry):
            add("error", "relative-entry", entry,
                "not an absolute path; resolution depends on cwd")
            maybe_scan(i, entry, entry)
            continue
        if entry in seen:
            add("warn", "duplicate", entry,
                f"same entry already at position {seen[entry] + 1}")
        seen.setdefault(entry, i)
        try:
            st = os.stat(entry)
        except FileNotFoundError:
            add("warn", "missing", entry, "directory does not exist")
            continue
        except PermissionError:
            add("error", "unsearchable", entry,
                "no permission to stat/search this directory")
            continue
        except OSError as exc:
            add("warn", "stat-error", entry, str(exc))
            continue
        if not stat.S_ISDIR(st.st_mode):
            add("error", "not-a-directory", entry,
                "entry exists but is not a directory")
            continue
        real = os.path.realpath(entry)
        if real in seen_real and entries[seen_real[real]] != entry:
            add("warn", "duplicate-realpath", entry,
                f"resolves to the same directory as position "
                f"{seen_real[real] + 1} ({entries[seen_real[real]]})")
        seen_real.setdefault(real, i)
        if not os.access(entry, os.X_OK):
            add("error", "unsearchable", entry,
                "directory exists but you cannot search it (no +x); "
                "programs inside are unreachable")
            continue
        mode = st.st_mode
        if mode & stat.S_IWOTH:
            add("error", "world-writable", entry,
                "any local user can drop a program here and it may run "
                "as you; remove o+w or drop the entry")
        elif mode & stat.S_IWGRP and (st.st_uid != os.geteuid()
                                      or st.st_gid != os.getgid()):
            add("warn", "group-writable", entry,
                "group-writable by a group that is not your primary "
                "group (or owned by another user): group members can "
                "drop programs here; check the group is one you trust")
        if st.st_uid not in (0, os.geteuid()):
            add("error" if os.geteuid() == 0 else "warn", "other-owned",
                entry, "owned by uid %d, not you or root: its owner can "
                "replace the programs you run from here" % st.st_uid)
        parent = os.path.dirname(os.path.abspath(entry))
        while True:
            try:
                pst = os.lstat(parent)
            except OSError:
                break
            if pst.st_mode & stat.S_IWOTH and not pst.st_mode & stat.S_ISVTX:
                add("error", "writable-ancestor", entry,
                    "ancestor %s is world-writable without the sticky "
                    "bit: a local user can replace this PATH entry" % parent)
                break
            if parent == os.path.dirname(parent):
                break
            parent = os.path.dirname(parent)
        # Scan each real directory once: usrmerge symlinks (/bin ->
        # /usr/bin) otherwise flood the report with fake shadowing.
        if real not in usable_real:
            usable_real.add(real)
            usable.append((i, entry, entry))

    # Shadowing: same executable name in more than one usable dir.
    first_seen = {}   # name -> (index, entry)
    shadowed = {}     # name -> list of (index, entry)
    scanned_total = 0
    for i, entry, fs_path in usable:
        try:
            with os.scandir(fs_path) as it:
                names = []
                for de in it:
                    names.append(de)
                    if len(names) > MAX_SCAN_PER_DIR:
                        break
        except OSError as exc:
            findings.append({"severity": "warn", "code": "unenumerable",
                             "entry": entry,
                             "detail": "cannot list this directory (%s); "
                             "it may still resolve known command names "
                             "(+x without +r), so shadowing from it is "
                             "unknown" % exc.strerror})
            continue
        if len(names) > MAX_SCAN_PER_DIR:
            findings.append({"severity": "warn", "code": "scan-truncated",
                             "entry": entry,
                             "detail": "more than %d entries; shadowing "
                             "analysis truncated" % MAX_SCAN_PER_DIR})
        for de in names:
            try:
                if not de.is_file(follow_symlinks=True):
                    continue
                if not os.access(de.path, os.X_OK):
                    continue
            except OSError:
                continue
            if de.name in first_seen:
                if first_seen[de.name][1] != entry:
                    shadowed.setdefault(de.name, []).append((i, entry))
            else:
                first_seen[de.name] = (i, entry)

    shadows = [{"name": name,
                "winner": first_seen[name][1],
                "shadowed_in": [e for _, e in lst]}
               for name, lst in sorted(shadowed.items())]
    return {"entries": entries, "findings": findings, "shadows": shadows,
            "executables_seen": len(first_seen)}


def which(name, path_value):
    """Explain resolution of one command name along PATH (no execution)."""
    if not name:
        return {"name": name, "note": "empty command name",
                "exists": False, "executable": False}
    if "/" in name:
        return {"name": name, "note": "contains /: shell uses it as a "
                "path directly, PATH is not consulted",
                "exists": os.path.isfile(name),
                "executable": os.path.isfile(name) and os.access(name, os.X_OK)}
    hits = []
    seen_real = set()
    for i, entry in enumerate(path_value.split(os.pathsep)):
        d = entry or "."
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            real = os.path.realpath(p)
            if real in seen_real:
                continue  # usrmerge alias of an earlier hit, not a shadow
            seen_real.add(real)
            hits.append({"position": i + 1, "path": p})
    return {"name": name, "winner": hits[0]["path"] if hits else None,
            "all": hits}


def redact(obj, home):
    """Replace the home path only at a path boundary: /home/user2 must
    not become ~2 when home is /home/user."""
    if not home or home == "/":
        return obj
    home = home.rstrip("/")
    if isinstance(obj, str):
        # Every boundary occurrence, including inside detail sentences
        # and //home or /home/./ spellings; /home/user2 stays intact.
        pat = re.compile(r"(?<![A-Za-z0-9_.-])/{1,2}" +
                         re.escape(home.lstrip("/")).replace(
                             "/", r"/(?:\./)?") +
                         r"(?=/|$|[^A-Za-z0-9_.-])")
        return pat.sub("~", obj)
    if isinstance(obj, dict):
        return {redact(k, home): redact(v, home) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, home) for v in obj]
    return obj


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="pathdoctor",
        description="Read-only PATH triage: broken entries, duplicates, "
                    "writable dirs, shadowed commands.")
    ap.add_argument("--path", default=None,
                    help="PATH value to audit (default: $PATH)")
    ap.add_argument("--which", metavar="NAME",
                    help="explain which file NAME resolves to, and what "
                         "it shadows")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--share", action="store_true",
                    help="redact your home directory, safe to paste")
    ap.add_argument("--max-shadows", type=int, default=25,
                    choices=range(0, 100000), metavar="N")
    ap.add_argument("--version", action="version",
                    version=f"pathdoctor {VERSION}")
    args = ap.parse_args(argv)

    path_unset = args.path is None and "PATH" not in os.environ
    path_value = args.path if args.path is not None \
        else os.environ.get("PATH", os.defpath)
    home = os.path.expanduser("~")

    if args.which is not None:
        result = which(args.which, path_value)
        if args.share:
            result = redact(result, home)
        if args.json:
            print(json.dumps(_jsonable(result), ensure_ascii=False, indent=2))
        elif "note" in result:
            print(f"{_safe(result['name'])}: {_safe(result['note'])}")
        elif result["winner"]:
            print(f"{_safe(result['name'])} -> {_safe(result['winner'])}")
            for h in result["all"][1:]:
                print(f"  shadows {_safe(h['path'])} (position {h['position']})")
        else:
            print(f"{_safe(result['name'])}: not found on PATH")
        return 0 if result.get("winner") or result.get("executable") else 1

    result = audit(path_value, home)
    if path_unset:
        result["findings"].insert(0, {
            "severity": "warn", "code": "path-unset", "entry": "",
            "detail": "PATH is unset (not empty): shells and execvp "
            "fall back to a default search path; auditing that "
            "default (%s)" % os.defpath})
    if args.share:
        result = redact(result, home)
    errors = [f for f in result["findings"] if f["severity"] == "error"]

    if args.json:
        print(json.dumps(_jsonable(result), ensure_ascii=False, indent=2))
    else:
        print(f"PATH: {len(result['entries'])} entries, "
              f"{result['executables_seen']} executables reachable")
        for f in result["findings"]:
            print(f"[{f['severity']}] {f['entry'] or '(empty)'}: "
                  f"{f['code']} — {f['detail']}")
        if not result["findings"]:
            print("No broken entries.")
        shadows = result["shadows"]
        if shadows:
            print(f"\nShadowed commands ({len(shadows)}): earlier dir wins")
            for s in shadows[:args.max_shadows]:
                print(f"  {s['name']}: {s['winner']} wins over "
                      f"{', '.join(s['shadowed_in'])}")
            if len(shadows) > args.max_shadows:
                print(f"  ... and {len(shadows) - args.max_shadows} more "
                      f"(--max-shadows / --json for all)")
        print("\nNote: shell aliases/functions/builtins and hashed command "
              "locations (hash -r) are not visible here.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

# pathdoctor

<!-- downloads:start -->
## ⬇️ التحميل | Download

- [pathdoctor-0.1.0.tar.gz](https://github.com/owlsfiles-ai/pathdoctor/releases/download/v0.1.0/pathdoctor-0.1.0.tar.gz)
- [صفحة الإصدارات | All releases](https://github.com/owlsfiles-ai/pathdoctor/releases)
<!-- downloads:end -->


**Why does my shell run THAT program? Read-only PATH triage.**

AI-generated, human-reviewed. Alpha (0.1.1). MIT.

Linux-first. It never executes anything found on `PATH`, never writes,
never needs sudo. One stdlib-only Python file.

## Use

```bash
python3 pathdoctor.py                  # audit $PATH
python3 pathdoctor.py --which python3  # winner + what it shadows
python3 pathdoctor.py --share          # redact home, safe to paste
python3 pathdoctor.py --json
```

Exit code: `1` if any error-severity finding, else `0`.

## What it checks

- Empty entry (current directory searched — command hijack risk),
  relative entries, unexpanded `~/` or `$VAR` (quoted PATH assignment)
- Missing / not-a-directory / unsearchable entries
- Duplicates, including symlink aliases of the same directory
  (usrmerge `/bin` → `/usr/bin` is reported once, not as 1,000+ fake
  shadowed commands — verified on a real system)
- World-writable PATH dirs (any local user can plant a program that
  runs as you); group-writable only when owned by someone else, so the
  common umask-002 home dir is not a false alarm
- Shadowed commands: same executable name in several dirs, who wins

## What it does not do

- Aliases, shell functions, builtins, and the shell's hashed command
  locations (`hash -r`) live inside your shell and are invisible here.
- It does not edit your shell startup files. It tells you what is wrong;
  you fix the line that sets PATH.

## Prior art, honestly

`which -a` / `type -a` list matches for one name; coreutils `pathchk`
checks path portability; `echo $PATH | tr : '\n'` shows entries raw.
None combine broken-entry causes (unexpanded `~`, empty=cwd), writable-dir
risk, duplicate aliases, and shadowing in one shareable report.
pathdoctor is that narrow combination, nothing more.

## Tests

```bash
python3 -m unittest -v   # 15 tests
```

## Changelog

- 0.1.1: `--share` redaction respects path boundaries (/home/user2 no longer becomes ~2); an existing directory with a literal `$`/`~` in its name is reported as used, not dead; unset PATH is distinguished from empty PATH; unlistable (+x without +r) and truncated directory scans are reported instead of silently skipped.

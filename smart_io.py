# AX: IO | SUM: token-efficient file read/grep/glob for AI agents; outlines large files, summarizes large result sets, redacts secret values | SIG: v1
"""smart-read: concentrated file I/O for AI agents.

Three operations, one rule: never dump more bytes into a model's context
than the question needs.

  read(path)  -> full file if small; structural outline if large
                 (focus='name' for one function/class, lines='N-M' for a range)
  grep(pat)   -> full matches if few; file:count summary if many
  glob(pat)   -> full list if short; per-directory counts if long

Secret-safe by construction: secret-bearing files (.env*, *.pem, credentials*,
...) and secret-named keys (TOKEN, API_KEY, PASSWORD, ...) have their VALUES
redacted before anything reaches the model's context. Key names are preserved.

Pairs with AX headers (github.com/Oldrich333/ax-headers): when a matched file
carries a line-1 `# AX:` header, grep summaries surface it, so the model knows
what a file is without opening it.
"""
from __future__ import annotations
import os
import re
from pathlib import Path

_SECRET_FILE_RE = re.compile(
    r"(^\.?env($|\.))|(\.(pem|key|p12|pfx)$)|(^\.?(npmrc|netrc|pgpass|htpasswd)$)"
    r"|(id_(rsa|ed25519|ecdsa|dsa)$)|(credentials?($|\.))|(secrets?($|\.))",
    re.IGNORECASE)
_SECRET_KEY_RE = re.compile(
    r"TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|API[_-]?KEY|APIKEY"
    r"|REFRESH_TOKEN|CLIENT_SECRET|CREDENTIAL|BEARER", re.IGNORECASE)
_SECRET_VAL_RE = re.compile(r"^[A-Za-z0-9_\-+/.=:~]{12,}$")
_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_KV_RE = re.compile(
    r'^(?P<lead>\s*["\']?)(?P<key>[A-Za-z_][\w.\-]*)'
    r'(?P<sep>["\']?\s*[:=]\s*)(?P<val>.+?)\s*$')
_AX_RE = re.compile(r"^#\s*AX:")


class SmartIO:
    TH = 2000  # chars; files at or below this are returned whole

    def __init__(self, workspace: str, aliases: str | None = None):
        self.root = Path(workspace).resolve()
        self.aliases = self._aliases(aliases if aliases is not None else os.environ.get("SMART_IO_ALIASES", ""))
        seen = {self.root}
        self.roots: list[Path] = [self.root]
        for _, dst in self.aliases:
            if dst not in seen:
                seen.add(dst)
                self.roots.append(dst)

    # -- secret redaction -------------------------------------------------

    def _redact_line(self, line: str, secret_file: bool) -> str:
        m = _KV_RE.match(line)
        if not m:
            return self._redact_kvless_secret(line) if secret_file else line
        val = m.group("val").strip().strip('"').strip("'")
        if not val or val.startswith(('${', '$(')):
            return line
        if secret_file or (_SECRET_KEY_RE.search(m.group("key")) and _SECRET_VAL_RE.match(val)):
            return f'{m.group("lead")}{m.group("key")}{m.group("sep")}<redacted:{len(val)}b>'
        return line

    def _redact_kvless_secret(self, line: str) -> str:
        # secret-bearing files only: redact standalone token/body lines (e.g. PEM
        # base64) that have no KEY=VALUE structure; keep delimiters and comments.
        s = line.strip()
        if not s or s.startswith("#") or (s.startswith("-----") and s.endswith("-----")):
            return line
        if "PRIVATE KEY" in s.upper() or _SECRET_VAL_RE.match(s) or _LONG_B64_RE.search(s):
            return "<redacted:secret-line>"
        return line

    def _redact_secrets(self, text: str, fname: str) -> str:
        secret_file = bool(_SECRET_FILE_RE.search(fname))
        lines = text.split("\n")
        new = [self._redact_line(l, secret_file) for l in lines]
        if new == lines:
            return text
        out = "\n".join(new)
        if secret_file:
            out = "[secret-safe: redacted secret values; key names preserved]\n" + out
        return out

    # -- read --------------------------------------------------------------

    def read(self, path: str, focus: str | None = None, lines: str | None = None, raw: bool = False) -> str:
        t = self._res(path)
        if not t.exists(): return f"error: not found: {path}"
        if not t.is_file(): return f"error: not a file: {path}"
        c = t.read_text(encoding="utf-8", errors="replace")
        if "\x00" in c[:512]: return f"error: binary file: {path}"
        c = self._redact_secrets(c, t.name)
        if raw or len(c) <= self.TH: return c
        if focus: return self._focus(c, str(focus))
        if lines: return self._lines(c, str(lines))
        return self._outline(t, c)

    # -- grep --------------------------------------------------------------

    _SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules", ".mypy_cache",
                            ".pytest_cache", ".tox", "dist", "build"})
    _MAX_GREP_FILES = 2000
    _MAX_FILE_BYTES = 512_000

    def grep(self, pattern: str, path: str = ".", include: str | None = None, raw: bool = False) -> str:
        try: rx = re.compile(pattern)
        except re.error as e: return f"error: invalid regex: {e}"
        root = self._res(path)
        if not root.exists(): return f"error: not found: {path}"
        matches: dict[str, list[tuple[int, str]]] = {}
        ax: dict[str, str] = {}
        total, scanned = 0, 0
        _ext = include.lstrip("*") if include else None

        def _iter():
            if root.is_file():
                yield root
                return
            for dirpath, dirnames, filenames in os.walk(root, topdown=True):
                dirnames[:] = [d for d in dirnames if d not in self._SKIP_DIRS and not d.startswith(".")]
                dp = Path(dirpath)
                for fn in sorted(filenames):
                    if not fn.startswith("."):
                        yield dp / fn

        for fp in _iter():
            if _ext and not fp.name.endswith(_ext): continue
            scanned += 1
            if scanned > self._MAX_GREP_FILES:
                return (f"error: >{self._MAX_GREP_FILES} files under '{path}'; "
                        "narrow to a subdirectory or add include='*.ext'")
            try:
                if fp.stat().st_size > self._MAX_FILE_BYTES: continue
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError: continue
            if "\x00" in text[:512]: continue
            _sf = bool(_SECRET_FILE_RE.search(fp.name))
            fms = [(i + 1, self._redact_line(l, _sf)) for i, l in enumerate(text.split("\n")) if rx.search(l)]
            if fms:
                disp = self._display(fp)
                matches[disp] = fms
                total += len(fms)
                first = text.split("\n", 1)[0]
                if _AX_RE.match(first):
                    ax[disp] = first.strip()
        if not matches: return f"no matches for /{pattern}/"
        if raw or total <= 50:
            return "\n".join(
                f"--- {f} ({len(m)}) ---\n" + "\n".join(f"  {ln}: {lt}" for ln, lt in m)
                for f, m in matches.items())
        body = (f"[{total} matches in {len(matches)} files]\n" +
                "\n".join(f"  {f}: {len(m)}" for f, m in sorted(matches.items(), key=lambda x: -len(x[1]))) +
                "\n[raw=true for all]")
        if ax:
            body += "\n[AX headers]\n" + "\n".join(f"  {f}: {h}" for f, h in sorted(ax.items()))
        return body

    # -- glob --------------------------------------------------------------

    def glob(self, pattern: str, raw: bool = False) -> str:
        try:
            base, pat = self._glob_base(pattern)
        except ValueError as e:
            return f"error: {e}"
        found = sorted(self._display(p) for p in base.glob(pat) if not p.name.startswith("."))
        if not found: return f"no files matching {pattern}"
        if raw or len(found) <= 30: return "\n".join(found)
        by_dir: dict[str, int] = {}
        for f in found:
            d = str(Path(f).parent) if "/" in f else "."
            by_dir[d] = by_dir.get(d, 0) + 1
        return (f"[{len(found)} files]\n" +
                "\n".join(f"  {d}/: {c}" for d, c in sorted(by_dir.items(), key=lambda x: -x[1])) +
                "\n[raw=true for all]")

    def _glob_base(self, pattern: str) -> tuple[Path, str]:
        p = Path(pattern)
        if not p.is_absolute():
            return self.root, pattern
        parts = p.parts
        magic = next((i for i, part in enumerate(parts) if any(ch in part for ch in "*?[")), len(parts))
        if magic == len(parts):
            return self._res(str(p.parent)), p.name
        base_s = str(Path(*parts[:magic])) if magic else "/"
        pat = str(Path(*parts[magic:])) if magic < len(parts) else "*"
        base = self._res(base_s)
        return base, pat

    # -- path resolution / trust boundary -----------------------------------

    def _display(self, p: Path) -> str:
        for r in self.roots:
            try: return str(p.relative_to(r))
            except ValueError: continue
        return str(p)

    def _res(self, path: str) -> Path:
        raw = self._raw(path)
        t = raw.resolve()
        if not self._within_any(t):
            raise ValueError(self._escape_msg(path))
        if raw.is_symlink() and not self._within_any(raw.resolve()):
            raise ValueError(self._escape_msg(path, kind="symlink"))
        return t

    def _within_any(self, path: Path) -> bool:
        return any(self._within(path, r) for r in self.roots)

    def _escape_msg(self, path: str, kind: str = "path") -> str:
        return f"{kind} '{path}' is outside trusted roots {self._roots_repr()}"

    def _roots_repr(self) -> str:
        return "[" + ", ".join(str(r) for r in self.roots) + "]"

    def _raw(self, path: str) -> Path:
        p = Path(path)
        if not p.is_absolute():
            return self.root / path
        rp = p.resolve()
        # If the path already resolves inside a trusted root, prefer it over alias
        # rewrites. Aliases bridge container <-> host mounts; they should not
        # redirect a path that already exists on this host.
        if rp.exists() or rp.parent.exists():
            for root in self.roots:
                if self._within(rp, root):
                    return rp
        for src, dst in self.aliases:
            if self._within(rp, src):
                return dst / rp.relative_to(src)
        return p

    @staticmethod
    def _within(path: Path, root: Path) -> bool:
        return path == root or root in path.parents

    def _aliases(self, spec: str) -> list[tuple[Path, Path]]:
        # spec: "src->dst" or "src=dst" pairs separated by ; , or newline.
        # Each dst that exists becomes a trusted secondary root.
        aliases: list[tuple[Path, Path]] = []
        for item in re.split(r"[;,\n]+", spec or ""):
            if not item.strip():
                continue
            if "->" in item:
                src_s, dst_s = item.split("->", 1)
            elif "=" in item:
                src_s, dst_s = item.split("=", 1)
            else:
                continue
            src, dst = Path(src_s.strip()).resolve(), Path(dst_s.strip()).resolve()
            if dst.exists():
                aliases.append((src, dst))
        seen: set[tuple[str, str]] = set()
        out: list[tuple[Path, Path]] = []
        for src, dst in aliases:
            key = (str(src), str(dst))
            if key not in seen:
                seen.add(key)
                out.append((src, dst))
        return out

    # -- large-file views ----------------------------------------------------

    def _outline(self, path: Path, c: str) -> str:
        fl = c.split('\n')
        parts = [f"{path.name} ({len(fl)} lines)"]
        if path.suffix == '.py':
            st = [f"  {'class' if s.startswith('class ') else 'def'} "
                  f"{s.split('(')[0].split(':')[0].split()[-1]} (L{i})"
                  for i, l in enumerate(fl, 1) for s in [l.strip()]
                  if s.startswith('class ') or (s.startswith('def ') and not l.startswith(' '))]
            if st: parts.append("Structure:\n" + '\n'.join(st))
        parts.append("Preview:\n" + '\n'.join(f"  {i}: {fl[i-1]}" for i in range(1, min(11, len(fl) + 1))))
        parts.append("[focus='name', lines='N-M', raw=true]")
        return '\n'.join(parts)

    def _focus(self, c: str, name: str) -> str:
        fl = c.split('\n')
        for i, l in enumerate(fl):
            if l.strip().startswith(f'def {name}') or l.strip().startswith(f'class {name}'):
                base = len(l) - len(l.lstrip())
                end = i + 1
                while end < len(fl):
                    if fl[end].strip() and len(fl[end]) - len(fl[end].lstrip()) <= base:
                        if fl[end].strip().startswith(('def ', 'class ')):
                            break
                    end += 1
                s = max(0, i - 3)
                return (f"[{name}: L{i+1}-L{end}]\n" +
                        '\n'.join(f"  {n}: {fl[n-1]}" for n in range(s + 1, end + 1)))
        return f"error: '{name}' not found"

    def _lines(self, c: str, rng: str) -> str:
        fl = c.split('\n')
        try:
            p = rng.split('-')
            s = max(1, int(p[0])) - 1
            e = min(len(fl), int(p[1])) if len(p) > 1 else s + 1
        except (ValueError, IndexError):
            return f"error: invalid range '{rng}'"
        return (f"[Lines {s+1}-{e} of {len(fl)}]\n" +
                '\n'.join(f"  {i}: {fl[i-1]}" for i in range(s + 1, e + 1)))

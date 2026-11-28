"""Read-only HTML views of a saved run's files."""

import codecs
import os
import stat
from html import escape
from pathlib import Path
from urllib.parse import quote, unquote

from .build_cve_db import CVE_ID
from .runs import run_directory, run_files_url

PREVIEW_LIMIT = 256 * 1024
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _listing(fd: int, url: str) -> str:
    children = []
    with os.scandir(fd) as entries:
        for entry in entries:
            folder = entry.is_dir(follow_symlinks=False)
            if folder or entry.is_file(follow_symlinks=False):
                children.append((not folder, entry.name))
    links = []
    for is_file, name in sorted(children):
        suffix = "" if is_file else "/"
        href = url + "/" + quote(name, errors="surrogateescape") + suffix
        links.append(f'<li><a href="{href}">{escape(name)}{suffix}</a></li>')
    return "<ul>" + "".join(links) + "</ul>" if links else "<p>Empty folder.</p>"


def _preview(parent: int, name: str) -> str:
    def opener(path: str, flags: int) -> int:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        return os.open(path, flags, dir_fd=parent)

    with open(name, "rb", opener=opener) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise FileNotFoundError
        data = stream.read(PREVIEW_LIMIT + 1)
    truncated = len(data) > PREVIEW_LIMIT
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        text = decoder.decode(data[:PREVIEW_LIMIT], final=not truncated)
    except UnicodeDecodeError:
        text = None
    if text is None or "\0" in text:
        return "<p>No UTF-8 text preview available.</p>"
    notice = (
        f"<p>Showing the first {PREVIEW_LIMIT // 1024} KiB.</p>" if truncated else ""
    )
    return f"{notice}<pre>\n{escape(text)}</pre>"


def _contents(work: Path, root: Path, relative: list[str], url: str) -> str:
    steps = (*root.relative_to(work).parts, *relative)
    fd = os.open(work, DIRECTORY_FLAGS)
    try:
        # Pin each parent so a running job cannot redirect the next lookup with a symlink.
        for index, name in enumerate(steps, start=1):
            if relative and index == len(steps):
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISREG(mode):
                    return _preview(fd, name)
            child = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return _listing(fd, url)
    finally:
        os.close(fd)


def workdir_page(work: Path, path: str) -> bytes:
    parts = [
        unquote(part, errors="surrogateescape")
        for part in path.removesuffix("/").split("/")
    ]
    if (
        len(parts) < 2
        or not CVE_ID.fullmatch(parts[0])
        or any(part in ("", ".", "..") or "/" in part or "\0" in part for part in parts)
    ):
        raise FileNotFoundError
    cve_id, run_id, *relative = parts
    root = run_directory(work / cve_id / run_id)
    if root is None:
        raise FileNotFoundError
    url = run_files_url(cve_id, run_id, *relative)
    body = _contents(work, root, relative, url)
    nav = f'<a href="/?q={cve_id}">Dashboard</a>'
    if relative:
        parent = url.rsplit("/", 1)[0] + "/"
        nav += f' · <a href="{parent}">Up one folder</a>'
    heading = escape(" / ".join(parts))
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>{heading} · XBench</title>
  <style>
    body {{ margin: 1.5rem; color: #1f2937; font: 1rem/1.5 Inter, system-ui, sans-serif; }}
    h1, li, pre {{ overflow-wrap: anywhere; }}
    pre {{ white-space: pre-wrap; }}
  </style>
</head>
<body><main><nav aria-label="File navigation">{nav}</nav><h1>{heading}</h1>{body}</main></body>
</html>""".encode("utf-8", errors="replace")

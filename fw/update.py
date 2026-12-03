"""Self-update from GitHub Releases.

Checks `https://api.github.com/repos/<repo>/releases/latest`, compares the
release tag with the running version+build, downloads the release tarball
and unpacks it over the installation directory (data/ is preserved), then
restarts the service when running under systemd.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Optional

from . import config

API_LATEST = "https://api.github.com/repos/{repo}/releases/latest"
INSTALL_DIR = Path(__file__).resolve().parent.parent  # repo root / /opt/fwgate


def _http_get(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": f"FWGate/{config.APP_VERSION}",
        "Accept": "application/vnd.github+json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def parse_tag(tag: str) -> tuple[str, int]:
    """'v0.2.0-15' -> ('0.2.0', 15); 'v0.2.0' -> ('0.2.0', 0)."""
    m = re.match(r"^v?(\d+\.\d+\.\d+)(?:-(\d+))?$", (tag or "").strip())
    if not m:
        return "0.0.0", 0
    return m.group(1), int(m.group(2) or 0)


def _version_tuple(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


def is_newer(remote_ver: str, remote_build: int, local_ver: str, local_build: str) -> bool:
    rv = _version_tuple(remote_ver)
    lv = _version_tuple(local_ver)
    if rv != lv:
        return rv > lv
    try:
        return remote_build > int(local_build)
    except ValueError:
        return True  # local 'dev' -> always consider release newer


def check_latest(repo: Optional[str] = None) -> dict:
    """Return {update: bool, version, build, tag, notes, published, url}."""
    repo = repo or config.GITHUB_REPO
    try:
        data = json.loads(_http_get(API_LATEST.format(repo=repo)).decode())
    except Exception as e:  # noqa: BLE001
        return {"update": False, "error": str(e), "repo": repo}
    tag = data.get("tag_name", "")
    ver, build = parse_tag(tag)
    local_build = config.BUILD
    newer = is_newer(ver, build, config.APP_VERSION, local_build)
    # packaged asset: fwgate-<tag>.tar.gz
    asset_url, asset_name = "", ""
    for a in data.get("assets") or []:
        name = a.get("name", "")
        if name.startswith("fwgate-") and name.endswith(".tar.gz"):
            asset_url = a.get("browser_download_url", "")
            asset_name = name
            break
    return {
        "update": newer,
        "repo": repo,
        "tag": tag,
        "version": ver,
        "build": build,
        "notes": (data.get("body") or "")[:2000],
        "published": data.get("published_at", ""),
        "url": data.get("html_url", ""),
        "tarball_url": data.get("tarball_url", ""),
        "asset_url": asset_url,
        "asset_name": asset_name,
        "local_version": config.APP_VERSION,
        "local_build": local_build,
    }


def _replace_tree(src_root: Path, dest: Path) -> None:
    """Copy fw/ package and top-level files from extracted release into dest."""
    # tarball extracts to <repo>-<tag>/
    pkg = src_root / "fw"
    if not pkg.is_dir():
        raise RuntimeError("invalid release archive: fw/ package missing")
    # replace python package
    target_pkg = dest / "fw"
    if target_pkg.exists():
        shutil.rmtree(target_pkg)
    shutil.copytree(pkg, target_pkg,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for name in ("README.md", "DESIGN.md", "install.sh", "LICENSE"):
        f = src_root / name
        if f.is_file():
            shutil.copy2(f, dest / name)


def apply_update(tarball_path: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="fwgate-upd-") as tmp:
        with tarfile.open(tarball_path) as tf:
            try:
                tf.extractall(tmp, filter="data")
            except TypeError:  # Python < 3.12 has no filter arg
                tf.extractall(tmp)
        # find extracted root (contains fw/)
        roots = [p for p in Path(tmp).iterdir() if p.is_dir()]
        root = next((r for r in roots if (r / "fw").is_dir()), None)
        if root is None and (Path(tmp) / "fw").is_dir():
            root = Path(tmp)
        if root is None:
            raise RuntimeError("fw/ not found in archive")
        # stamp build info BEFORE replacing (read while tmp still exists)
        try:
            info = json.loads((root / "fw" / "build_info.json").read_text()) \
                if (root / "fw" / "build_info.json").exists() else {}
        except Exception:  # noqa: BLE001
            info = {}
        _replace_tree(root, INSTALL_DIR)
    # restart service if managed by systemd
    restarted = False
    if os.geteuid() == 0 and shutil.which("systemctl"):
        try:
            res = subprocess.run(["systemctl", "restart", "fwgate.service"],
                                 capture_output=True, text=True, timeout=30)
            restarted = res.returncode == 0
        except Exception:  # noqa: BLE001
            restarted = False
    return {"ok": True, "build_info": info, "restarted": restarted,
            "install_dir": str(INSTALL_DIR)}


def download_latest(dest: Optional[Path] = None) -> tuple[Optional[Path], dict]:
    info = check_latest()
    if info.get("error"):
        return None, info
    if not info.get("update"):
        return None, info
    # Try packaged release asset first (contains stamped build_info.json);
    # fall back to GitHub's source tarball (codeload — fewer redirects).
    candidates = []
    if info.get("asset_url"):
        candidates.append((info["asset_url"], info.get("asset_name") or "fwgate.tar.gz"))
    if info.get("tarball_url"):
        candidates.append((info["tarball_url"], f"fwgate-{info['tag']}-src.tar.gz"))
    if not candidates:
        return None, {**info, "error": "no tarball in release"}
    errors = []
    for url, fname in candidates:
        target = dest or (Path(tempfile.gettempdir()) / fname)
        try:
            data = _http_get(url, timeout=60)
            target.write_bytes(data)
            return target, info
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))
    return None, {**info, "error": "; ".join(errors)}


def update() -> dict:
    """Full update flow: check → download → replace → restart."""
    path, info = download_latest()
    if path is None:
        return {**info, "ok": False, "step": "download"}
    try:
        res = apply_update(path)
        # source tarballs lack CI-stamped build_info.json — write from release meta
        binfo = INSTALL_DIR / "fw" / "build_info.json"
        if not binfo.exists() and info.get("tag"):
            try:
                binfo.write_text(json.dumps({
                    "version": info.get("version", config.APP_VERSION),
                    "build": info.get("build", 0),
                    "tag": info["tag"],
                    "date": info.get("published", ""),
                }, indent=2) + "\n")
            except OSError:
                pass
        return {**info, **res, "step": "done"}
    except Exception as e:  # noqa: BLE001
        return {**info, "ok": False, "step": "apply", "error": str(e)}

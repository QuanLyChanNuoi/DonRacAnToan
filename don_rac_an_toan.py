#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dọn Rác An Toàn v1.0.0 — app PC Windows dọn rác theo danh sách trắng.

Nguyên tắc an toàn:
- Chỉ xóa đúng các nhóm cache/temp đã liệt kê, quét trước, người dùng duyệt.
- Media và Database Zalo không bao giờ nằm trong kế hoạch xóa.
- AI chỉ phân tích siêu dữ liệu và đưa lời khuyên dạng văn bản;
  AI không thể kích hoạt việc xóa. Mọi đường dẫn AI nhắc tới đều được
  chương trình kiểm tra lại với vùng cấm và dữ liệu đã quét.
- Khóa API do người dùng tự nhập, lưu mã hóa DPAPI trên máy của họ,
  không nhúng khóa vào app, không ghi khóa vào nhật ký.
Chỉ dùng thư viện chuẩn Python. Logic thuần chạy được trên Linux để kiểm thử;
các lời gọi Windows đều có kiểm tra nền tảng.
"""
from __future__ import annotations

import base64
import ctypes
import json
import ntpath
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

APP_NAME = "Dọn Rác An Toàn"
APP_VERSION = "1.0.0"
IS_WINDOWS = sys.platform.startswith("win")
DAY = 86400

try:
    import winreg  # chỉ có trên Windows
except ImportError:  # pragma: no cover - Linux
    winreg = None


# --------------------------------------------------------------------------
# Hàm thuần (kiểm thử được trên mọi nền tảng)
# --------------------------------------------------------------------------

def fmt_bytes(num) -> str:
    try:
        num = float(num)
    except (TypeError, ValueError):
        num = 0.0
    if num >= 1024 ** 3:
        return f"{num / 1024 ** 3:,.2f} GB"
    if num >= 1024 ** 2:
        return f"{num / 1024 ** 2:,.1f} MB"
    if num >= 1024:
        return f"{num / 1024:,.0f} KB"
    return f"{num:,.0f} B"


def _win_norm(path) -> str:
    """Chuẩn hóa đường dẫn kiểu Windows để so sánh (dùng ntpath)."""
    p = str(path).replace("/", "\\").strip().strip('"')
    p = ntpath.normpath(p)
    return p.lower()


def is_forbidden_path(path) -> bool:
    """Vùng cấm tuyệt đối: không bao giờ xóa, kể cả AI đề xuất."""
    p = _win_norm(path)
    parts = [seg for seg in p.split("\\") if seg]
    joined = "\\" + "\\".join(parts) + "\\"

    if parts and parts[-1] in ("pagefile.sys", "swapfile.sys", "hiberfil.sys"):
        return True
    forbidden_fragments = (
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\windows\\installer\\",
        "\\winsxs\\",
        "\\windows\\prefetch\\",
        "\\system volume information\\",
        "\\$recycle.bin\\",
        "\\recovery\\",
        "\\programdata\\package cache\\",
        "\\zalodata\\database\\",
    )
    for frag in forbidden_fragments:
        if frag in joined:
            return True
    if joined.endswith("\\zalodata\\database\\"):
        return True
    # Zalo media: cấm toàn bộ, trừ media\temp và file .zip trong media\update
    if "\\zalodata\\media\\" in joined or joined.endswith("\\zalodata\\media\\"):
        if "\\zalodata\\media\\temp\\" in joined:
            return False
        if "\\zalodata\\media\\update\\" in joined and p.endswith(".zip"):
            return False
        return True
    # OneDrive: không đụng (dữ liệu đồng bộ đám mây)
    for seg in parts:
        if seg == "onedrive" or seg.startswith("onedrive -") or seg.startswith("onedrive-"):
            return True
    # Gốc hồ sơ trình duyệt và file nhạy cảm trong hồ sơ: cấm.
    # Chỉ cache con (Cache/Code Cache/GPUCache) mới được xóa.
    if "\\user data\\" in joined:
        tail = joined.split("\\user data\\", 1)[1].strip("\\")
        tail_parts = [s for s in tail.split("\\") if s]
        if len(tail_parts) <= 1:
            return True  # chính thư mục Default / Profile *
        if tail_parts[0] == "default" or tail_parts[0].startswith("profile "):
            if len(tail_parts) >= 2 and tail_parts[1] in (
                    "cache", "code cache", "gpucache"):
                return False
            return True
    if parts and parts[-1] in ("cookies", "login data", "history",
                               "bookmarks", "web data", "current session",
                               "current tabs", "last session", "last tabs"):
        return True
    return False


def is_age_eligible(mtime: float, min_age_days: float, now: float = None) -> bool:
    if now is None:
        now = time.time()
    return mtime < now - min_age_days * DAY


def select_old_zalo_versions(entries):
    """entries: danh sách (tên, mtime, đường dẫn). Giữ bản mới nhất theo mtime."""
    versions = [e for e in entries if str(e[0]).lower().startswith("zalo-")]
    if len(versions) <= 1:
        return [], (versions[0] if versions else None)
    ordered = sorted(versions, key=lambda e: e[1], reverse=True)
    return ordered[1:], ordered[0]


EXCLUDED_DIR_NAMES = {"$recycle.bin", "system volume information", "recovery",
                      "config.msi", "msocache"}


def _is_hidden_or_system(path: Path) -> bool:
    if path.name.startswith("."):
        return True
    if IS_WINDOWS:
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            if attrs != -1 and attrs & (0x2 | 0x4):  # HIDDEN | SYSTEM
                return True
        except Exception:
            pass
    return False


def find_empty_folders(root) -> list:
    """Thư mục trống (kể cả chỉ chứa thư mục trống lồng nhau), sâu trước.

    Không đi vào thư mục ẩn/hệ thống, symlink/junction, thư mục hệ thống
    của Windows. Thư mục gốc không bao giờ bị liệt kê.
    """
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        return []
    info = {}  # path -> (file_count, [subdir paths], blocked)
    order = []
    stack = [root]
    while stack:
        current = stack.pop()
        file_count = 0
        subdirs = []
        blocked = False
        try:
            entries = list(os.scandir(current))
        except OSError:
            entries = []
            blocked = True
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    sub = Path(entry.path)
                    subdirs.append(sub)
                    if (entry.name.lower() in EXCLUDED_DIR_NAMES
                            or entry.is_symlink()
                            or _is_hidden_or_system(sub)):
                        info[sub] = (1, [], True)  # coi như có nội dung
                    else:
                        stack.append(sub)
                else:
                    file_count += 1
            except OSError:
                file_count += 1
        info[current] = (file_count, subdirs, blocked)
        order.append(current)
    empty = set()
    for current in sorted(order, key=lambda p: len(p.parts), reverse=True):
        if current == root:
            continue
        file_count, subdirs, blocked = info.get(current, (1, [], True))
        if blocked or file_count > 0:
            continue
        if all(sub in empty for sub in subdirs):
            empty.add(current)
    return sorted(empty, key=lambda p: len(p.parts), reverse=True)


def redact_metadata(obj, home=None):
    """Che tên người dùng/đường dẫn hồ sơ trong siêu dữ liệu gửi AI."""
    home_str = str(home or Path.home())
    username = ntpath.basename(home_str.replace("/", "\\").rstrip("\\"))
    win_home = home_str.replace("/", "\\")
    fwd_home = win_home.replace("\\", "/")

    def clean(value):
        if isinstance(value, str):
            out = value.replace(win_home, "%USERPROFILE%")
            out = out.replace(fwd_home, "%USERPROFILE%")
            out = out.replace(home_str, "%USERPROFILE%")
            if username and len(username) > 2:
                out = re.sub(re.escape(username), "%USER%", out, flags=re.I)
            return out
        if isinstance(value, dict):
            return {clean(k): clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(v) for v in value]
        return value

    return clean(obj)


_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|*?]+")


def validate_ai_paths(text: str, scanned_paths) -> list:
    """Trích đường dẫn AI nhắc tới; gắn cờ vùng cấm / không có trong dữ liệu quét."""
    scanned = {_win_norm(p) for p in scanned_paths}
    results = []
    seen = set()
    for match in _PATH_RE.findall(text or ""):
        candidate = match.rstrip(".,;:)]")
        key = _win_norm(candidate)
        if key in seen:
            continue
        seen.add(key)
        if is_forbidden_path(candidate):
            status = "VÙNG CẤM"
        elif key in scanned or any(
                key.startswith(s + "\\") or s.startswith(key + "\\")
                for s in scanned):
            status = "có trong dữ liệu quét"
        else:
            status = "KHÔNG có trong dữ liệu quét (có thể AI bịa)"
        results.append((candidate, status))
    return results


def media_type_of(ext: str) -> str:
    ext = ext.lower()
    if ext in (".mp4", ".mov", ".mkv", ".avi", ".webm"):
        return "Video"
    if ext in (".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic"):
        return "Ảnh"
    if ext in (".mp3", ".m4a", ".aac", ".wav", ".ogg"):
        return "Âm thanh"
    if ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
               ".zip", ".rar", ".7z"):
        return "Tài liệu/nén"
    return f"Khác ({ext or 'không đuôi'})"


# --------------------------------------------------------------------------
# DPAPI (Windows) — khóa API chỉ lưu mã hóa trên máy người dùng
# --------------------------------------------------------------------------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not IS_WINDOWS:
        raise RuntimeError("DPAPI chỉ có trên Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = func(ctypes.byref(blob_in), None, None, None, None, 0,
              ctypes.byref(blob_out))
    if not ok:
        raise RuntimeError("DPAPI thất bại")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def encrypt_secret(plain: str) -> dict:
    if not plain:
        return {"method": "", "data": ""}
    if IS_WINDOWS:
        return {"method": "dpapi",
                "data": base64.b64encode(
                    _dpapi(plain.encode("utf-8"), True)).decode("ascii")}
    # Ngoài Windows (môi trường kiểm thử): không lưu khóa thật xuống đĩa.
    return {"method": "none", "data": ""}


def decrypt_secret(record: dict) -> str:
    if not record or record.get("method") != "dpapi" or not record.get("data"):
        return ""
    try:
        return _dpapi(base64.b64decode(record["data"]), False).decode("utf-8")
    except Exception:
        return ""


def settings_dir() -> Path:
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else Path.home() / ".config"
    return base / "DonRacAnToan"


def load_settings() -> dict:
    path = settings_dir() / "settings.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings(settings: dict) -> None:
    folder = settings_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "settings.json").write_text(
        json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------
# Quét hệ thống
# --------------------------------------------------------------------------

@dataclass
class CleanGroup:
    group_id: str
    title: str
    description: str
    files: list = field(default_factory=list)   # [(path, size)]
    dirs: list = field(default_factory=list)    # thư mục rỗng sẽ gỡ sau
    special: str = ""                            # windows_update/recycle/empty_dirs/delete_roots
    note: str = ""
    enabled: bool = True
    selected: bool = True

    @property
    def size(self) -> int:
        return sum(size for _, size in self.files)

    @property
    def count(self) -> int:
        if self.special == "empty_dirs":
            return len(self.dirs)
        return len(self.files)


def iter_files(root, min_age_days=None, now=None):
    """Duyệt file dưới root, bỏ qua symlink/junction. Trả (path, size, mtime)."""
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        return
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    if not entry.is_symlink():
                        stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    stat = entry.stat(follow_symlinks=False)
                    if min_age_days is not None and not is_age_eligible(
                            stat.st_mtime, min_age_days, now):
                        continue
                    yield Path(entry.path), stat.st_size, stat.st_mtime
            except OSError:
                continue


def measure_folder(root):
    size = 0
    count = 0
    for _, file_size, _ in iter_files(root):
        size += file_size
        count += 1
    return size, count


def folder_group(group_id, title, description, roots, min_age_days=None,
                 special="", now=None) -> CleanGroup:
    group = CleanGroup(group_id, title, description, special=special)
    for root in roots:
        for path, size, _ in iter_files(root, min_age_days, now):
            if not is_forbidden_path(path):
                group.files.append((str(path), size))
    return group


def home_dir() -> Path:
    return Path(os.path.expandvars(str(Path.home())))


def fixed_drives():
    """[(ký tự, nhãn, tổng, trống, loại)] — loại 3 = cố định, 2 = USB."""
    drives = []
    if IS_WINDOWS:
        kernel32 = ctypes.windll.kernel32
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = f"{letter}:\\"
            drive_type = kernel32.GetDriveTypeW(root)
            if drive_type not in (2, 3):
                continue
            label_buf = ctypes.create_unicode_buffer(261)
            kernel32.GetVolumeInformationW(root, label_buf, 261, None, None,
                                          None, None, 0)
            try:
                usage = shutil.disk_usage(root)
            except OSError:
                continue
            drives.append((letter, label_buf.value, usage.total,
                           usage.free, drive_type))
    else:
        usage = shutil.disk_usage("/")
        drives.append(("C", "root", usage.total, usage.free, 3))
    return drives


def drive_free(letter="C") -> int:
    try:
        return shutil.disk_usage(f"{letter}:\\" if IS_WINDOWS else "/").free
    except OSError:
        return 0


def pending_reboot() -> bool:
    if not IS_WINDOWS or winreg is None:
        return False
    keys = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    )
    for key in keys:
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key).Close()
            return True
        except OSError:
            continue
    return False


def hibernate_status(home=None):
    hiberfil = Path("C:/hiberfil.sys") if IS_WINDOWS else None
    size = 0
    enabled = False
    if hiberfil and hiberfil.exists():
        try:
            size = hiberfil.stat().st_size
            enabled = size > 0
        except OSError:
            pass
    return enabled, size


def scan_clean_groups(progress=None, now=None) -> list:
    """Quét toàn bộ nhóm dọn an toàn (chỉ đọc)."""
    home = home_dir()
    local = home / "AppData" / "Local"
    roaming = home / "AppData" / "Roaming"
    groups = []

    def report(text):
        if progress:
            progress(text)

    report("Đang quét cache Windows Update…")
    wu = folder_group(
        "windows_update", "Cache Windows Update",
        "File cập nhật đã tải trong SoftwareDistribution\\Download. "
        "Tự bỏ qua nếu Windows đang chờ khởi động lại.",
        [Path("C:/Windows/SoftwareDistribution/Download")],
        special="windows_update", now=now)
    if pending_reboot():
        wu.enabled = False
        wu.selected = False
        wu.note = "Windows đang chờ khởi động lại — hãy Restart rồi quét lại."
    groups.append(wu)

    report("Đang quét cache bộ cập nhật Google/Cốc Cốc…")
    groups.append(folder_group(
        "updater_cache", "Cache bộ cập nhật Google/Cốc Cốc",
        "crx_cache của GoogleUpdater/CocCocUpdater; bộ cập nhật tự tải lại khi cần.",
        [Path("C:/Program Files (x86)/Google/GoogleUpdater/crx_cache"),
         local / "Google" / "GoogleUpdater" / "crx_cache",
         Path("C:/Program Files (x86)/CocCoc/CocCocUpdater/crx_cache")],
        now=now))

    report("Đang quét cache Zalo (không đụng media/Database)…")
    zalo_data = roaming / "ZaloData"
    zalo_cache_roots = [zalo_data / name for name in
                        ("Cache", "Code Cache", "GPUCache", "DawnCache",
                         "DawnGraphiteCache", "DawnWebGPUCache", "resp_cache")]
    zalo_cache_roots.append(zalo_data / "media" / "temp")
    zalo_group = folder_group(
        "zalo_cache", "Cache Zalo + thư mục tạm Zalo",
        "Chỉ cache và media\\temp. Media và Database Zalo được giữ nguyên.",
        zalo_cache_roots, now=now)
    update_dir = zalo_data / "media" / "update"
    if update_dir.is_dir():
        for path, size, _ in iter_files(update_dir, now=now):
            if path.suffix.lower() == ".zip" and not is_forbidden_path(path):
                zalo_group.files.append((str(path), size))
    groups.append(zalo_group)

    report("Đang quét bản Zalo cũ…")
    zalo_programs = local / "Programs" / "Zalo"
    entries = []
    if zalo_programs.is_dir():
        for child in zalo_programs.iterdir():
            if child.is_dir() and child.name.lower().startswith("zalo-"):
                try:
                    entries.append((child.name, child.stat().st_mtime, child))
                except OSError:
                    pass
    old_versions, newest = select_old_zalo_versions(entries)
    old_group = CleanGroup(
        "zalo_old", "Bản Zalo cũ (giữ bản mới nhất)",
        "Thư mục phiên bản Zalo cũ trong Local\\Programs\\Zalo; "
        "xóa thì mất khả năng quay lại bản cũ.",
        special="delete_roots")
    if newest:
        old_group.note = f"Giữ lại bản mới nhất: {newest[0]}"
    for _, _, path in old_versions:
        for file_path, size, _ in iter_files(path, now=now):
            if not is_forbidden_path(file_path):
                old_group.files.append((str(file_path), size))
        old_group.dirs.append(str(path))
    groups.append(old_group)

    report("Đang quét bộ cài cập nhật cũ hơn 7 ngày…")
    installer_group = CleanGroup(
        "updater_installers", "Bộ cài cập nhật cũ hơn 7 ngày",
        "installer.exe / *-Setup.exe trong các thư mục *-updater; "
        "app tự tải lại khi có bản mới.")
    if local.is_dir():
        for child in local.iterdir():
            if child.is_dir() and child.name.lower().endswith("-updater"):
                for path, size, mtime in iter_files(child, now=now):
                    name = path.name.lower()
                    if (name == "installer.exe" or name.endswith("-setup.exe")) \
                            and is_age_eligible(mtime, 7, now) \
                            and not is_forbidden_path(path):
                        installer_group.files.append((str(path), size))
    groups.append(installer_group)

    report("Đang quét file temp hệ thống cũ hơn 1 ngày…")
    groups.append(folder_group(
        "system_temp", "File temp hệ thống cũ hơn 1 ngày",
        "Temp người dùng, Temp Windows, C:\\Temp, CrashDumps, Minidump. "
        "File mới hơn 1 ngày hoặc đang khóa sẽ được giữ.",
        [local / "Temp", Path("C:/Windows/Temp"), Path("C:/Temp"),
         local / "CrashDumps", Path("C:/Windows/Minidump")],
        min_age_days=1, now=now))

    report("Đang quét file .tmp/.temp cũ hơn 7 ngày…")
    tmp_group = CleanGroup(
        "user_tmp", "File .tmp/.temp cũ hơn 7 ngày trong thư mục dữ liệu",
        "Chỉ đuôi .tmp/.temp trong Downloads, Documents, Desktop, "
        "Pictures, Videos, Music.")
    for name in ("Downloads", "Documents", "Desktop", "Pictures", "Videos",
                 "Music"):
        for path, size, _ in iter_files(home / name, min_age_days=7, now=now):
            if path.suffix.lower() in (".tmp", ".temp") \
                    and not is_forbidden_path(path):
                tmp_group.files.append((str(path), size))
    groups.append(tmp_group)

    report("Đang quét cache trình duyệt…")
    browsers = (
        ("Chrome", local / "Google" / "Chrome" / "User Data"),
        ("Edge", local / "Microsoft" / "Edge" / "User Data"),
        ("Cốc Cốc", local / "CocCoc" / "Browser" / "User Data"),
    )
    for browser_name, base in browsers:
        roots = []
        if base.is_dir():
            for profile in base.iterdir():
                if profile.is_dir() and (profile.name == "Default"
                                         or profile.name.startswith("Profile ")):
                    for cache_name in ("Cache", "Code Cache", "GPUCache"):
                        roots.append(profile / cache_name)
        groups.append(folder_group(
            f"browser_{browser_name}", f"Cache trình duyệt {browser_name}",
            "Chỉ Cache/Code Cache/GPUCache trong Default/Profile *. "
            "Không đụng cookie, mật khẩu, lịch sử, dấu trang.",
            roots, now=now))

    report("Đang quét log Zoom và file tạm Claude…")
    groups.append(folder_group(
        "zoom_logs", "Log Zoom", "Thư mục logs của Zoom trong Roaming.",
        [roaming / "Zoom" / "logs"], now=now))
    claude_group = CleanGroup(
        "claude_tmp", "File tạm Claude",
        "rootfs.vhdx.tmp của Claude nếu còn sót lại.")
    claude_tmp = (local / "Claude-3p" / "vm_bundles" / "claudevm.bundle"
                  / "rootfs.vhdx.tmp")
    if claude_tmp.is_file():
        try:
            claude_group.files.append(
                (str(claude_tmp), claude_tmp.stat().st_size))
        except OSError:
            pass
    groups.append(claude_group)

    report("Đang đo Thùng rác…")
    recycle_group = CleanGroup(
        "recycle", "Thùng rác các ổ cố định",
        "Làm sạch Thùng rác bằng cơ chế chính thức của Windows.",
        special="recycle")
    for letter, _label, _total, _free, drive_type in fixed_drives():
        if drive_type != 3:
            continue
        size, count = measure_folder(Path(f"{letter}:/$Recycle.Bin")) \
            if IS_WINDOWS else (0, 0)
        if count:
            recycle_group.files.append((f"{letter}:\\$Recycle.Bin", size))
    groups.append(recycle_group)

    report("Đang quét thư mục trống vùng an toàn…")
    empty_group = CleanGroup(
        "empty_dirs", "Thư mục trống vùng an toàn",
        "Downloads/Documents/Desktop/Pictures/Videos/Music trên C: và "
        "các ổ cố định khác. Không đụng Windows, Program Files, AppData, "
        "OneDrive, thư mục ẩn/hệ thống/junction. Gần như không giải phóng "
        "dung lượng, chủ yếu làm gọn.",
        special="empty_dirs")
    for name in ("Downloads", "Documents", "Desktop", "Pictures", "Videos",
                 "Music"):
        empty_group.dirs.extend(str(p) for p in find_empty_folders(home / name))
    if IS_WINDOWS:
        for letter, _label, _total, _free, drive_type in fixed_drives():
            if drive_type == 3 and letter != "C":
                empty_group.dirs.extend(
                    str(p) for p in find_empty_folders(Path(f"{letter}:/")))
    empty_group.dirs = [d for d in empty_group.dirs
                        if not is_forbidden_path(d)]
    groups.append(empty_group)
    report("Quét xong.")
    return groups


def delete_group(group: CleanGroup, log) -> tuple:
    """Xóa một nhóm; trả (số file đã xóa, dung lượng, số bị khóa/bỏ qua)."""
    deleted = 0
    freed = 0
    skipped = 0
    if group.special == "recycle":
        if IS_WINDOWS:
            try:
                result = ctypes.windll.shell32.SHEmptyRecycleBinW(
                    None, None, 0x7)  # không hỏi, không hiện tiến trình/âm thanh
                if result in (0, -2147418113):
                    freed = group.size
                    deleted = group.count
                    log(f"Đã làm sạch Thùng rác ({fmt_bytes(freed)}).")
                else:
                    skipped = group.count
                    log(f"Làm sạch Thùng rác trả mã {result}.")
            except Exception as exc:
                skipped = group.count
                log(f"Lỗi làm sạch Thùng rác: {exc}")
        return deleted, freed, skipped
    if group.special == "empty_dirs":
        for folder in sorted(group.dirs, key=len, reverse=True):
            if is_forbidden_path(folder):
                skipped += 1
                log(f"Bỏ qua vùng cấm: {folder}")
                continue
            try:
                os.rmdir(folder)
                deleted += 1
            except OSError:
                skipped += 1
        log(f"Thư mục trống: đã xóa {deleted}, bỏ qua {skipped}.")
        return deleted, freed, skipped

    services_stopped = []
    if group.special == "windows_update" and IS_WINDOWS:
        if pending_reboot():
            log("Bỏ qua cache Windows Update: Windows đang chờ khởi động lại.")
            return 0, 0, group.count
        for service in ("wuauserv", "bits"):
            proc = subprocess.run(["net", "stop", service],
                                  capture_output=True, text=True,
                                  creationflags=getattr(subprocess,
                                                        "CREATE_NO_WINDOW", 0))
            if proc.returncode == 0:
                services_stopped.append(service)
    try:
        for path, size in group.files:
            if is_forbidden_path(path):
                skipped += 1
                log(f"Bỏ qua vùng cấm: {path}")
                continue
            try:
                os.remove(path)
                deleted += 1
                freed += size
            except OSError:
                skipped += 1  # đang khóa hoặc không có quyền
        if group.special == "delete_roots":
            for root in group.dirs:
                if is_forbidden_path(root):
                    continue
                shutil.rmtree(root, ignore_errors=True)
                if Path(root).exists():
                    skipped += 1
    finally:
        for service in services_stopped:
            subprocess.run(["net", "start", service], capture_output=True,
                           text=True,
                           creationflags=getattr(subprocess,
                                                 "CREATE_NO_WINDOW", 0))
    log(f"{group.title}: đã xóa {deleted} file, giải phóng "
        f"{fmt_bytes(freed)}, bỏ qua/bị khóa {skipped}.")
    return deleted, freed, skipped



# --------------------------------------------------------------------------
# Quét sâu siêu dữ liệu cho AI (không đọc nội dung file)
# --------------------------------------------------------------------------

def subfolder_sizes(root, top=25):
    root = Path(root)
    rows = []
    if not root.is_dir():
        return rows
    for child in root.iterdir():
        if child.is_dir() and not child.is_symlink():
            size, count = measure_folder(child)
            rows.append({"path": str(child), "size": size, "files": count})
        elif child.is_file():
            try:
                rows.append({"path": str(child),
                             "size": child.stat().st_size, "files": 1})
            except OSError:
                pass
    rows.sort(key=lambda r: r["size"], reverse=True)
    return rows[:top]


def installed_apps(top=40):
    apps = []
    if not IS_WINDOWS or winreg is None:
        return apps
    roots = (
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    seen = set()
    for hive, key_path in roots:
        try:
            key = winreg.OpenKey(hive, key_path)
        except OSError:
            continue
        index = 0
        while True:
            try:
                sub_name = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            try:
                sub = winreg.OpenKey(key, sub_name)
                name = winreg.QueryValueEx(sub, "DisplayName")[0]
                try:
                    size_kb = int(winreg.QueryValueEx(sub, "EstimatedSize")[0])
                except OSError:
                    size_kb = 0
                sub.Close()
            except OSError:
                continue
            if name and name not in seen and size_kb > 0:
                seen.add(name)
                apps.append({"name": str(name), "size": size_kb * 1024})
        key.Close()
    apps.sort(key=lambda a: a["size"], reverse=True)
    return apps[:top]


def zalo_media_breakdown(media_root):
    media_root = Path(media_root)
    result = {"total_size": 0, "total_files": 0, "by_type": {},
              "by_year": {}, "age_buckets": {}}
    if not media_root.is_dir():
        return result
    now = time.time()
    buckets = {label: {"size": 0, "files": 0, "video_size": 0}
               for label in ("cũ hơn 1 năm", "cũ hơn 2 năm", "cũ hơn 3 năm")}
    for path, size, mtime in iter_files(media_root):
        result["total_size"] += size
        result["total_files"] += 1
        kind = media_type_of(path.suffix)
        entry = result["by_type"].setdefault(kind, {"size": 0, "files": 0})
        entry["size"] += size
        entry["files"] += 1
        year = str(datetime.fromtimestamp(mtime).year)
        entry = result["by_year"].setdefault(year, {"size": 0, "files": 0})
        entry["size"] += size
        entry["files"] += 1
        for label, years in (("cũ hơn 1 năm", 1), ("cũ hơn 2 năm", 2),
                             ("cũ hơn 3 năm", 3)):
            if mtime < now - years * 365 * DAY:
                buckets[label]["size"] += size
                buckets[label]["files"] += 1
                if kind == "Video":
                    buckets[label]["video_size"] += size
    result["age_buckets"] = buckets
    return result


def deep_scan_metadata(progress=None) -> dict:
    home = home_dir()
    local = home / "AppData" / "Local"
    roaming = home / "AppData" / "Roaming"

    def report(text):
        if progress:
            progress(text)

    report("Đang quét sâu AppData Roaming…")
    roaming_rows = subfolder_sizes(roaming)
    report("Đang quét sâu AppData Local…")
    local_rows = subfolder_sizes(local)
    report("Đang quét Windows/Program Files/ProgramData…")
    windows_rows = subfolder_sizes(Path("C:/Windows")) if IS_WINDOWS else []
    pf_rows = subfolder_sizes(Path("C:/Program Files")) if IS_WINDOWS else []
    pf86_rows = subfolder_sizes(Path("C:/Program Files (x86)")) if IS_WINDOWS else []
    pd_rows = subfolder_sizes(Path("C:/ProgramData")) if IS_WINDOWS else []

    report("Đang tổng hợp đuôi file và file lớn trong thư mục người dùng…")
    ext_totals = {}
    largest = []
    for path, size, mtime in iter_files(home):
        ext = path.suffix.lower() or "(không đuôi)"
        entry = ext_totals.setdefault(ext, {"size": 0, "files": 0})
        entry["size"] += size
        entry["files"] += 1
        if size >= 200 * 1024 ** 2:
            largest.append({"extension": ext, "size": size,
                            "year": datetime.fromtimestamp(mtime).year,
                            "folder": str(path.parent)})
    largest.sort(key=lambda r: r["size"], reverse=True)
    ext_rows = sorted(
        ({"extension": k, **v} for k, v in ext_totals.items()),
        key=lambda r: r["size"], reverse=True)[:25]

    report("Đang phân tích Zalo media theo loại/năm/tuổi…")
    media = zalo_media_breakdown(roaming / "ZaloData" / "media")
    report("Đang đọc danh sách phần mềm đã cài…")
    apps = installed_apps()
    drives = [{"letter": letter, "label": label, "total": total,
               "free": free, "type": drive_type}
              for letter, label, total, free, drive_type in fixed_drives()]
    enabled, hiber_size = hibernate_status()
    metadata = {
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "drives": drives,
        "hibernate_enabled": enabled,
        "hiberfil_size": hiber_size,
        "pending_reboot": pending_reboot(),
        "appdata_roaming_top": roaming_rows,
        "appdata_local_top": local_rows,
        "windows_top": windows_rows,
        "program_files_top": pf_rows,
        "program_files_x86_top": pf86_rows,
        "programdata_top": pd_rows,
        "extension_totals_home": ext_rows,
        "largest_files_over_200mb": largest[:60],
        "installed_apps_estimated": apps,
        "zalo_media": media,
        "safety_rules": [
            "Không bao giờ xóa tay Windows\\System32, Windows\\Installer, "
            "WinSxS, pagefile.sys, ProgramData\\Package Cache.",
            "Media và Database Zalo là dữ liệu người dùng, không phải rác.",
            "Không xóa cookie/mật khẩu/lịch sử trình duyệt, không đụng OneDrive.",
        ],
    }
    report("Quét sâu xong.")
    return redact_metadata(metadata, home)


def collect_scanned_paths(metadata: dict) -> list:
    paths = []
    for key in ("appdata_roaming_top", "appdata_local_top", "windows_top",
                "program_files_top", "program_files_x86_top",
                "programdata_top"):
        for row in metadata.get(key, []):
            paths.append(row.get("path", ""))
    for row in metadata.get("largest_files_over_200mb", []):
        paths.append(row.get("folder", ""))
    return [p for p in paths if p]


AI_PROMPT = """Bạn là cố vấn dọn ổ cứng Windows cho người dùng Việt Nam.
Dưới đây là SIÊU DỮ LIỆU quét máy (đường dẫn thư mục, dung lượng, số file,
đuôi file, năm sửa; không có nội dung file, tên người dùng đã che).
Hãy phân tích sâu và trả lời bằng tiếng Việt, đúng cấu trúc:
1. Tóm tắt: ổ đĩa đang chật vì đâu, 3 nguyên nhân lớn nhất kèm số liệu.
2. Xóa an toàn: từng mục, dung lượng dự kiến, cách xóa an toàn.
3. Cân nhắc: mục cần người dùng quyết định (lưu trữ/chuyển ổ/gỡ app),
   nêu rõ mất gì nếu xóa.
4. Không được đụng: mục tuyệt đối không xóa tay và lý do.
5. Ước tính tổng dung lượng có thể giải phóng ở từng mức.
6. Cảnh báo: rủi ro cụ thể trên máy này.
Quy tắc bắt buộc: không đề xuất xóa tay Windows\\System32, Windows\\Installer,
WinSxS, pagefile.sys, ProgramData\\Package Cache, media/Database Zalo,
cookie/mật khẩu/lịch sử trình duyệt, OneDrive. Không bịa đường dẫn ngoài
dữ liệu. Không đưa lệnh shell để chạy. Bạn chỉ cố vấn, chương trình và
người dùng mới quyết định xóa.

SIÊU DỮ LIỆU JSON:
"""


def _http_json(url, payload, headers, timeout=90):
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "ignore")[:500]
        except Exception:
            pass
        if exc.code in (401, 403):
            raise RuntimeError(
                "Khóa API không hợp lệ hoặc chưa được cấp quyền "
                f"(HTTP {exc.code}). Hãy kiểm tra lại khóa.") from exc
        if exc.code == 429:
            raise RuntimeError(
                "Đã chạm hạn mức miễn phí / giới hạn tốc độ (HTTP 429). "
                "Hãy đợi vài phút rồi thử lại.") from exc
        raise RuntimeError(f"AI trả lỗi HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Không kết nối được tới dịch vụ AI: {exc.reason}") \
            from exc


def call_ai(provider: str, model: str, api_key: str, metadata: dict,
            timeout=120) -> str:
    prompt = AI_PROMPT + json.dumps(metadata, ensure_ascii=False)
    if provider == "gemini":
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               f"{model}:generateContent")
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        data = _http_json(url, payload, {"x-goog-api-key": api_key}, timeout)
        try:
            parts = data["candidates"][0]["content"]["parts"]
            return "".join(part.get("text", "") for part in parts).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"Phản hồi Gemini không như mong đợi: "
                               f"{str(data)[:500]}") from exc
    if provider == "groq":
        url = "https://api.groq.com/openai/v1/chat/completions"
        payload = {"model": model,
                   "messages": [{"role": "user", "content": prompt}],
                   "temperature": 0.2}
        data = _http_json(url, payload,
                          {"Authorization": f"Bearer {api_key}"}, timeout)
        try:
            return data["choices"][0]["message"]["content"].strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"Phản hồi Groq không như mong đợi: "
                               f"{str(data)[:500]}") from exc
    raise RuntimeError(f"Nhà cung cấp AI không hỗ trợ: {provider}")


def test_ai_key(provider: str, model: str, api_key: str) -> str:
    reply = call_ai(provider, model, api_key,
                    {"ping": "Chỉ trả lời đúng một từ: OK"}, timeout=30)
    return reply[:200]


def offline_analysis(metadata: dict) -> str:
    """Phân tích theo quy tắc, không phải AI — dùng khi chưa có khóa."""
    lines = ["PHÂN TÍCH OFFLINE THEO QUY TẮC (không phải AI)",
             "Nhập khóa Gemini/Groq miễn phí của bạn để có phân tích sâu "
             "bằng AI. Phần dưới đây do chương trình tự chấm theo số liệu "
             "quét được.", ""]
    for drive in metadata.get("drives", []):
        if drive["total"]:
            used_pct = 100 * (drive["total"] - drive["free"]) / drive["total"]
            lines.append(f"Ổ {drive['letter']}: trống "
                         f"{fmt_bytes(drive['free'])} / "
                         f"{fmt_bytes(drive['total'])} "
                         f"(đã dùng {used_pct:.0f}%).")
    lines.append("")
    lines.append("Thư mục Roaming lớn nhất:")
    for row in metadata.get("appdata_roaming_top", [])[:8]:
        lines.append(f"  {fmt_bytes(row['size']):>12}  {row['files']} file  "
                     f"{row['path']}")
    media = metadata.get("zalo_media", {})
    if media.get("total_size"):
        lines.append("")
        lines.append(f"Zalo media: {fmt_bytes(media['total_size'])}, "
                     f"{media['total_files']} file — đây là dữ liệu, "
                     "không phải rác; cân nhắc chuyển sang ổ Backup "
                     "bằng tab Zalo Media Backup.")
        for label, bucket in media.get("age_buckets", {}).items():
            lines.append(f"  {label}: {bucket['files']} file, "
                         f"{fmt_bytes(bucket['size'])} "
                         f"(riêng video {fmt_bytes(bucket['video_size'])}).")
    lines.append("")
    lines.append("Thư mục Local lớn nhất:")
    for row in metadata.get("appdata_local_top", [])[:8]:
        lines.append(f"  {fmt_bytes(row['size']):>12}  {row['files']} file  "
                     f"{row['path']}")
    if metadata.get("hibernate_enabled"):
        lines.append("")
        lines.append(f"Hibernate đang bật, hiberfil.sys "
                     f"{fmt_bytes(metadata['hiberfil_size'])}; tắt Hibernate "
                     "lấy lại dung lượng này nhưng mất Fast Startup.")
    if metadata.get("pending_reboot"):
        lines.append("")
        lines.append("Windows đang chờ khởi động lại; hãy Restart trước "
                     "khi dọn cache Windows Update.")
    lines.append("")
    lines.append("Không được đụng: Windows\\System32, Windows\\Installer, "
                 "WinSxS, pagefile.sys, ProgramData\\Package Cache, "
                 "media/Database Zalo, cookie/mật khẩu trình duyệt, OneDrive.")
    lines.append("Việc xóa an toàn hãy dùng tab Tổng quan & Dọn rác "
                 "(danh sách trắng, quét trước, bạn duyệt từng nhóm).")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Zalo Media Backup hai giai đoạn (copy - kiểm chứng - junction)
# --------------------------------------------------------------------------

def zalo_paths(home=None):
    home = home or home_dir()
    zalo_data = home / "AppData" / "Roaming" / "ZaloData"
    return zalo_data, zalo_data / "media", zalo_data / "Database"


def is_junction(path) -> bool:
    path = Path(path)
    if not IS_WINDOWS:
        return path.is_symlink()
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
        return attrs != -1 and bool(attrs & 0x400)  # REPARSE_POINT
    except Exception:
        return False


def junction_target(path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def zalo_running() -> bool:
    if not IS_WINDOWS:
        return False
    proc = subprocess.run(["tasklist", "/FI", "IMAGENAME eq Zalo.exe"],
                          capture_output=True, text=True,
                          creationflags=getattr(subprocess,
                                                "CREATE_NO_WINDOW", 0))
    return "Zalo.exe" in proc.stdout


def find_backup_drive(letter=None):
    drives = [d for d in fixed_drives() if d[0] != "C"]
    if letter:
        letter = letter.strip().strip(":").upper()
        for drive in drives:
            if drive[0] == letter:
                return drive
        return None
    candidates = [d for d in drives if "backup" in d[1].lower()]
    return candidates[0] if len(candidates) == 1 else None


def robocopy(source, dest, log_path) -> int:
    proc = subprocess.run(
        ["robocopy.exe", str(source), str(dest), "/E", "/COPY:DAT",
         "/DCOPY:T", "/R:2", "/W:2", "/MT:8", "/NP",
         f"/LOG+:{log_path}"],
        capture_output=True, text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return proc.returncode  # < 8 là thành công


def zalo_backup_phase1(letter, log, progress=None):
    """Sao chép + kiểm chứng + tạo junction; giữ bản gốc media.old-*."""
    if not IS_WINDOWS:
        raise RuntimeError("Tính năng này chỉ chạy trên Windows.")
    zalo_data, source, database = zalo_paths()
    if not source.is_dir():
        raise RuntimeError(f"Không tìm thấy thư mục media: {source}")
    if is_junction(source):
        raise RuntimeError("Media Zalo đã là junction; hãy dùng giai đoạn 2 "
                           "để xóa bản gốc sau khi kiểm tra.")
    if zalo_running():
        raise RuntimeError("Zalo đang chạy. Hãy đóng Zalo hoàn toàn, "
                           "kể cả biểu tượng ở khay hệ thống, rồi thử lại.")
    drive = find_backup_drive(letter)
    if drive is None:
        raise RuntimeError("Không tìm thấy ổ Backup. Hãy nhập ký tự ổ "
                           "(ví dụ D) hoặc đặt nhãn ổ chứa chữ Backup.")
    drive_letter, label, _total, free, drive_type = drive
    dest_parent = Path(f"{drive_letter}:/ZaloData-media-backup")
    dest = dest_parent / "media"
    marker = dest_parent / ".zalo-media-backup-marker.txt"
    if dest.is_dir() and not marker.exists():
        _size, count = measure_folder(dest)
        if count > 0:
            raise RuntimeError(
                f"Thư mục đích đã có dữ liệu nhưng không phải của chương "
                f"trình này: {dest}. Hãy đổi tên thư mục đó rồi thử lại.")
    source_size, source_count = measure_folder(source)
    db_size, _db_count = measure_folder(database)
    needed = source_size + db_size + 2 * 1024 ** 3
    log(f"Media: {source_count} file, {fmt_bytes(source_size)}; "
        f"Database sao lưu kèm {fmt_bytes(db_size)}; "
        f"ổ {drive_letter}: ({label}) trống {fmt_bytes(free)}, "
        f"cần tối thiểu {fmt_bytes(needed)}.")
    if free < needed:
        raise RuntimeError("Ổ Backup không đủ dung lượng. Chưa sao chép gì.")
    if drive_type == 2:
        log("CẢNH BÁO: ổ USB/removable — sau khi chuyển phải luôn cắm ổ "
            "này và giữ nguyên ký tự ổ mỗi lần dùng Zalo.")
    dest_parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("Zalo media backup created "
                      + datetime.now().isoformat(timespec="seconds"),
                      encoding="utf-8")
    robo_log = dest_parent / "robocopy-log.txt"
    if progress:
        progress("Đang sao chép media sang ổ Backup…")
    code = robocopy(source, dest, robo_log)
    log(f"Robocopy media kết thúc, mã {code} (dưới 8 là thành công).")
    if code >= 8:
        raise RuntimeError("Sao chép media có lỗi; bản gốc vẫn nguyên. "
                           "Chạy lại để sao chép tiếp phần thiếu.")
    dest_size, dest_count = measure_folder(dest)
    log(f"Kiểm chứng: nguồn {source_count} file/{fmt_bytes(source_size)}, "
        f"đích {dest_count} file/{fmt_bytes(dest_size)}.")
    if dest_count != source_count or dest_size != source_size:
        raise RuntimeError("Số file/dung lượng chưa khớp; chưa chuyển "
                           "junction. Chạy lại để sao chép tiếp.")
    if progress:
        progress("Đang sao lưu Database lịch sử chat…")
    db_code = robocopy(database, dest_parent / "Database-backup", robo_log)
    log(f"Robocopy Database kết thúc, mã {db_code}.")
    for extra in zalo_data.glob("ftsm_*.db*"):
        shutil.copy2(extra, dest_parent / extra.name)
    if zalo_running():
        raise RuntimeError("Zalo vừa được mở lại; đã sao chép xong nhưng "
                           "chưa tạo junction. Đóng Zalo rồi chạy lại.")
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    old_path = zalo_data / f"media.old-{stamp}"
    source.rename(old_path)
    proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(source), str(dest)],
                          capture_output=True, text=True,
                          creationflags=getattr(subprocess,
                                                "CREATE_NO_WINDOW", 0))
    if proc.returncode != 0 or not is_junction(source):
        if source.exists() and not is_junction(source):
            shutil.rmtree(source, ignore_errors=True)
        old_path.rename(source)
        raise RuntimeError("Tạo junction thất bại; đã khôi phục thư mục gốc.")
    log(f"Đã tạo junction: {source} -> {dest}")
    log(f"Bản gốc giữ tại: {old_path}")
    log("Mở Zalo kiểm tra ảnh/video/file cũ. Tốt rồi đóng Zalo và dùng "
        "giai đoạn 2 để xóa bản gốc, giải phóng ổ C:.")
    return {"dest": str(dest), "old": str(old_path),
            "size": source_size, "count": source_count}


def zalo_backup_phase2(log):
    """Xóa bản gốc media.old-* sau khi junction đã tốt (người dùng xác nhận)."""
    if not IS_WINDOWS:
        raise RuntimeError("Tính năng này chỉ chạy trên Windows.")
    zalo_data, source, _database = zalo_paths()
    if not is_junction(source):
        raise RuntimeError("Media Zalo chưa phải junction; hãy chạy giai đoạn 1 trước.")
    target = junction_target(source)
    if target and not Path(target).exists():
        raise RuntimeError("Không thấy ổ Backup/đích đến. Hãy cắm lại ổ "
                           "Backup đúng ký tự cũ; KHÔNG xóa bản gốc lúc này.")
    if zalo_running():
        raise RuntimeError("Zalo đang chạy. Hãy đóng Zalo hoàn toàn rồi thử lại.")
    old_folders = [p for p in zalo_data.iterdir()
                   if p.is_dir() and p.name.startswith("media.old-")]
    if not old_folders:
        log("Không còn bản gốc media.old trên ổ C:. Việc chuyển đã hoàn tất.")
        return 0
    freed = 0
    for old in old_folders:
        if old.parent != zalo_data or not old.name.startswith("media.old-"):
            continue
        size, _count = measure_folder(old)
        shutil.rmtree(old, ignore_errors=False)
        freed += size
        log(f"Đã xóa bản gốc {old} ({fmt_bytes(size)}).")
    log(f"Ổ C: còn trống {fmt_bytes(drive_free('C'))}.")
    return freed



# --------------------------------------------------------------------------
# Giao diện Tkinter
# --------------------------------------------------------------------------

try:
    import tkinter as tk
    from tkinter import messagebox, ttk
except ImportError:  # pragma: no cover
    tk = None


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1060x720")
        self.root.minsize(860, 560)
        self.queue = queue.Queue()
        self.groups = []
        self.group_vars = {}
        self.metadata = None
        self.settings = load_settings()
        self.busy = False
        self._build_style()
        self._build_layout()
        self.refresh_overview()
        self.log(f"{APP_NAME} v{APP_VERSION} sẵn sàng. "
                 "Media và Database Zalo luôn được giữ nguyên.")
        self.root.after(120, self._poll_queue)

    # -- khung chung -------------------------------------------------------
    def _build_style(self):
        style = ttk.Style()
        try:
            style.theme_use("vista" if IS_WINDOWS else "clam")
        except tk.TclError:
            pass
        style.configure(".", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 15, "bold"))
        style.configure("Head.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Footer.TLabel", font=("Segoe UI", 9))

    def _build_layout(self):
        header = ttk.Frame(self.root, padding=(12, 8))
        header.pack(fill="x")
        ttk.Label(header, text=f"{APP_NAME}",
                  style="Title.TLabel").pack(side="left")
        ttk.Label(header, text="  Quét trước — bạn duyệt — mới xóa. "
                  "AI chỉ cố vấn, không tự xóa.").pack(side="left")
        self.status_var = tk.StringVar(value="Sẵn sàng")
        ttk.Label(header, textvariable=self.status_var).pack(side="right")

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=4)
        self.tab_clean = ttk.Frame(self.notebook, padding=10)
        self.tab_ai = ttk.Frame(self.notebook, padding=10)
        self.tab_zalo = ttk.Frame(self.notebook, padding=10)
        self.tab_log = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_clean, text="Tổng quan & Dọn rác")
        self.notebook.add(self.tab_ai, text="Phân tích sâu AI")
        self.notebook.add(self.tab_zalo, text="Zalo Media Backup")
        self.notebook.add(self.tab_log, text="Nhật ký")

        footer = ttk.Frame(self.root, padding=(12, 6))
        footer.pack(fill="x", side="bottom")
        self.footer_var = tk.StringVar()
        ttk.Label(footer, textvariable=self.footer_var,
                  style="Footer.TLabel").pack(side="left")
        self.progress = ttk.Progressbar(footer, mode="indeterminate",
                                        length=220)
        self.progress.pack(side="right")

        self._build_clean_tab()
        self._build_ai_tab()
        self._build_zalo_tab()
        self._build_log_tab()
        self._update_footer()

    def _update_footer(self):
        self.footer_var.set(
            f"{APP_NAME} v{APP_VERSION}  |  Ổ C: còn trống "
            f"{fmt_bytes(drive_free('C'))}  |  Khóa API lưu mã hóa DPAPI "
            "trên máy này")

    def log(self, text):
        stamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{stamp}] {text}"
        self.queue.put(("log", line))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "log":
                    self.log_text.insert("end", payload + "\n")
                    self.log_text.see("end")
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "done":
                    self.busy = False
                    self.progress.stop()
                    self._update_footer()
                    if payload:
                        payload()
        except queue.Empty:
            pass
        self.root.after(120, self._poll_queue)

    def run_worker(self, work, on_done=None):
        if self.busy:
            messagebox.showinfo(APP_NAME, "Đang có tác vụ chạy, hãy đợi xong.")
            return
        self.busy = True
        self.progress.start(12)

        def runner():
            try:
                work()
            except Exception as exc:  # báo lỗi tiếng Việt, không nuốt lỗi
                self.log(f"Lỗi: {exc}")
                self.queue.put(("status", f"Lỗi: {exc}"))
            finally:
                self.queue.put(("done", on_done))

        threading.Thread(target=runner, daemon=True).start()

    # -- tab dọn rác -------------------------------------------------------
    def _build_clean_tab(self):
        top = ttk.Frame(self.tab_clean)
        top.pack(fill="x")
        self.overview_var = tk.StringVar(value="Đang đọc thông tin ổ đĩa…")
        ttk.Label(top, textvariable=self.overview_var,
                  justify="left").pack(side="left", anchor="nw")
        buttons = ttk.Frame(top)
        buttons.pack(side="right", anchor="ne")
        ttk.Button(buttons, text="Quét rác an toàn",
                   command=self.on_scan).pack(fill="x", pady=2)
        ttk.Button(buttons, text="Dọn các mục đã chọn",
                   command=self.on_clean).pack(fill="x", pady=2)
        ttk.Button(buttons, text="DISM dọn WinSxS (tùy chọn)",
                   command=self.on_dism).pack(fill="x", pady=2)
        ttk.Button(buttons, text="Tắt Hibernate (nếu đang bật)",
                   command=self.on_hibernate_off).pack(fill="x", pady=2)

        self.c_bar = ttk.Progressbar(self.tab_clean, maximum=100, length=600)
        self.c_bar.pack(fill="x", pady=(8, 2))
        self.selected_var = tk.StringVar(
            value="Chưa quét. Bấm “Quét rác an toàn” để liệt kê trước, "
                  "chưa xóa gì.")
        ttk.Label(self.tab_clean, textvariable=self.selected_var,
                  style="Head.TLabel").pack(anchor="w", pady=4)

        container = ttk.Frame(self.tab_clean)
        container.pack(fill="both", expand=True)
        self.group_canvas = tk.Canvas(container, highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical",
                                  command=self.group_canvas.yview)
        self.group_frame = ttk.Frame(self.group_canvas)
        self.group_frame.bind(
            "<Configure>",
            lambda e: self.group_canvas.configure(
                scrollregion=self.group_canvas.bbox("all")))
        self.group_canvas.create_window((0, 0), window=self.group_frame,
                                        anchor="nw")
        self.group_canvas.configure(yscrollcommand=scrollbar.set)
        self.group_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def refresh_overview(self):
        def work():
            lines = []
            c_pct = 0
            for letter, label, total, free, drive_type in fixed_drives():
                kind = "cố định" if drive_type == 3 else "USB/removable"
                lines.append(f"Ổ {letter}: {label} ({kind}) — trống "
                             f"{fmt_bytes(free)} / {fmt_bytes(total)}")
                if letter == "C" and total:
                    c_pct = 100 * (total - free) / total
            _zalo_data, media, _db = zalo_paths()
            media_size, media_count = measure_folder(media)
            lines.append(f"Zalo media: {fmt_bytes(media_size)}, "
                         f"{media_count} file — GIỮ NGUYÊN, không nằm "
                         "trong kế hoạch xóa.")
            enabled, hiber_size = hibernate_status()
            lines.append("Hibernate: " + (
                f"đang bật (hiberfil.sys {fmt_bytes(hiber_size)})"
                if enabled else "đã tắt"))
            if pending_reboot():
                lines.append("Windows đang chờ khởi động lại — hãy Restart "
                             "trước khi dọn cache Windows Update.")
            text = "\n".join(lines)
            self.queue.put(("status", "Sẵn sàng"))
            self.root.after(0, lambda: (self.overview_var.set(text),
                                        self.c_bar.configure(value=c_pct)))
        threading.Thread(target=work, daemon=True).start()

    def on_scan(self):
        def work():
            self.groups = scan_clean_groups(
                progress=lambda t: self.queue.put(("status", t)))
            total = sum(g.size for g in self.groups if g.enabled)
            self.log(f"Quét xong: {len(self.groups)} nhóm, tổng có thể "
                     f"dọn khoảng {fmt_bytes(total)} (chưa xóa gì).")
            self.queue.put(("status", "Quét xong, hãy chọn nhóm muốn dọn"))
        self.run_worker(work, on_done=self._render_groups)

    def _render_groups(self):
        for child in self.group_frame.winfo_children():
            child.destroy()
        self.group_vars = {}
        for group in self.groups:
            var = tk.BooleanVar(value=group.selected and group.enabled)
            self.group_vars[group.group_id] = var
            row = ttk.Frame(self.group_frame, padding=(4, 3))
            row.pack(fill="x", anchor="w")
            check = ttk.Checkbutton(
                row, variable=var, command=self._update_selected_total,
                state="normal" if group.enabled else "disabled")
            check.pack(side="left", anchor="n")
            text = (f"{group.title} — {fmt_bytes(group.size)}, "
                    f"{group.count} mục\n{group.description}")
            if group.note:
                text += f"\n{group.note}"
            ttk.Label(row, text=text, justify="left",
                      wraplength=820).pack(side="left", anchor="w")
        self._update_selected_total()
        self.refresh_overview()

    def _selected_groups(self):
        return [g for g in self.groups
                if g.enabled and self.group_vars.get(g.group_id)
                and self.group_vars[g.group_id].get()]

    def _update_selected_total(self):
        selected = self._selected_groups()
        total = sum(g.size for g in selected)
        empty_count = sum(len(g.dirs) for g in selected
                          if g.special == "empty_dirs")
        extra = f" + {empty_count} thư mục trống" if empty_count else ""
        self.selected_var.set(
            f"Đã chọn {len(selected)} nhóm, dự kiến giải phóng khoảng "
            f"{fmt_bytes(total)}{extra}. Media/Database Zalo không bị đụng.")

    def on_clean(self):
        if not self.groups:
            messagebox.showinfo(APP_NAME, "Hãy quét trước để liệt kê kế hoạch.")
            return
        selected = self._selected_groups()
        if not selected:
            messagebox.showinfo(APP_NAME, "Chưa chọn nhóm nào.")
            return
        total = sum(g.size for g in selected)
        listing = "\n".join(f"• {g.title}: {fmt_bytes(g.size)}"
                            for g in selected)
        if not messagebox.askyesno(
                APP_NAME,
                f"Dọn {len(selected)} nhóm sau, dự kiến giải phóng khoảng "
                f"{fmt_bytes(total)}?\n\n{listing}\n\n"
                "Hãy đóng Chrome, Edge, Cốc Cốc, Zalo, Claude trước. "
                "File đang khóa sẽ bị bỏ qua. Media/Database Zalo, "
                "cookie/mật khẩu trình duyệt và OneDrive không bị đụng."):
            return

        def work():
            free_before = drive_free("C")
            self.log(f"Bắt đầu dọn. Ổ C: trống trước {fmt_bytes(free_before)}.")
            for group in selected:
                self.queue.put(("status", f"Đang dọn: {group.title}…"))
                delete_group(group, self.log)
            free_after = drive_free("C")
            self.log(f"Dọn xong. Ổ C: trống sau {fmt_bytes(free_after)} "
                     f"(tăng {fmt_bytes(max(0, free_after - free_before))}).")
            self.queue.put(("status", "Dọn xong"))
            self.groups = scan_clean_groups(
                progress=lambda t: self.queue.put(("status", t)))
        self.run_worker(work, on_done=self._render_groups)

    def on_dism(self):
        if not IS_WINDOWS:
            messagebox.showinfo(APP_NAME, "DISM chỉ chạy trên Windows.")
            return
        if not messagebox.askyesno(
                APP_NAME,
                "Chạy DISM StartComponentCleanup để dọn WinSxS theo cách "
                "chính thức của Windows?\n\nCó thể mất 5–20 phút, đừng tắt "
                "máy. Đây là bước tùy chọn, tách riêng khỏi dọn rác thường."):
            return

        def work():
            self.queue.put(("status", "Đang chạy DISM phân tích…"))
            analyze = subprocess.run(
                ["Dism.exe", "/Online", "/Cleanup-Image",
                 "/AnalyzeComponentStore"],
                capture_output=True, text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            for line in (analyze.stdout or "").splitlines():
                if line.strip():
                    self.log("DISM: " + line.strip())
            self.queue.put(("status", "Đang chạy DISM StartComponentCleanup…"))
            clean = subprocess.run(
                ["Dism.exe", "/Online", "/Cleanup-Image",
                 "/StartComponentCleanup"],
                capture_output=True, text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            for line in (clean.stdout or "").splitlines():
                if line.strip():
                    self.log("DISM: " + line.strip())
            self.log(f"DISM kết thúc, mã {clean.returncode}. "
                     f"Ổ C: trống {fmt_bytes(drive_free('C'))}.")
            self.queue.put(("status", "DISM xong"))
        self.run_worker(work, on_done=self.refresh_overview)

    def on_hibernate_off(self):
        enabled, size = hibernate_status()
        if not enabled:
            messagebox.showinfo(APP_NAME, "Hibernate đã tắt rồi.")
            return
        if not messagebox.askyesno(
                APP_NAME,
                f"Tắt Hibernate để lấy lại {fmt_bytes(size)}?\n\n"
                "Máy sẽ mất Hibernate và Fast Startup, khởi động có thể "
                "chậm hơn một chút."):
            return

        def work():
            proc = subprocess.run(["powercfg", "/hibernate", "off"],
                                  capture_output=True, text=True,
                                  creationflags=getattr(
                                      subprocess, "CREATE_NO_WINDOW", 0))
            self.log(f"Tắt Hibernate, mã {proc.returncode}. "
                     f"Ổ C: trống {fmt_bytes(drive_free('C'))}.")
        self.run_worker(work, on_done=self.refresh_overview)

    # -- tab AI ------------------------------------------------------------
    def _build_ai_tab(self):
        form = ttk.Frame(self.tab_ai)
        form.pack(fill="x")
        ttk.Label(form, text="Nhà cung cấp:").grid(row=0, column=0, sticky="w")
        self.provider_var = tk.StringVar(
            value=self.settings.get("provider", "gemini"))
        provider_box = ttk.Combobox(
            form, textvariable=self.provider_var, state="readonly",
            values=("gemini", "groq"), width=14)
        provider_box.grid(row=0, column=1, sticky="w", padx=4)
        provider_box.bind("<<ComboboxSelected>>", self._provider_changed)
        ttk.Label(form, text="Model:").grid(row=0, column=2, sticky="w")
        self.model_var = tk.StringVar(value=self._saved_model())
        ttk.Entry(form, textvariable=self.model_var, width=34).grid(
            row=0, column=3, sticky="w", padx=4)
        ttk.Label(form, text="Khóa API của bạn:").grid(
            row=1, column=0, sticky="w", pady=4)
        self.key_var = tk.StringVar()
        self.key_entry = ttk.Entry(form, textvariable=self.key_var,
                                   show="•", width=52)
        self.key_entry.grid(row=1, column=1, columnspan=3, sticky="w",
                            padx=4, pady=4)
        self.key_status_var = tk.StringVar()
        ttk.Label(form, textvariable=self.key_status_var).grid(
            row=2, column=0, columnspan=4, sticky="w")
        ttk.Label(
            form,
            text="Khóa miễn phí do bạn tự tạo (Gemini: Google AI Studio; "
                 "Groq: console.groq.com). Khóa chỉ lưu mã hóa DPAPI trên "
                 "máy này, không nhúng vào app, không ghi vào nhật ký. "
                 "AI chỉ nhận siêu dữ liệu thư mục/dung lượng, không nhận "
                 "nội dung file, tên người dùng được che.",
            wraplength=980, justify="left").grid(
                row=3, column=0, columnspan=4, sticky="w", pady=4)
        buttons = ttk.Frame(self.tab_ai)
        buttons.pack(fill="x", pady=4)
        ttk.Button(buttons, text="Lưu khóa (mã hóa DPAPI)",
                   command=self.on_save_key).pack(side="left", padx=2)
        ttk.Button(buttons, text="Kiểm tra khóa",
                   command=self.on_test_key).pack(side="left", padx=2)
        ttk.Button(buttons, text="Quét sâu + Phân tích AI",
                   command=self.on_ai_analyze).pack(side="left", padx=2)
        ttk.Button(buttons, text="Phân tích offline (không cần khóa)",
                   command=self.on_offline_analyze).pack(side="left", padx=2)
        self.ai_text = tk.Text(self.tab_ai, wrap="word",
                               font=("Segoe UI", 10))
        self.ai_text.pack(fill="both", expand=True)
        self._refresh_key_status()

    def _saved_model(self):
        provider = self.settings.get("provider", "gemini")
        defaults = {"gemini": "gemini-2.5-flash",
                    "groq": "llama-3.3-70b-versatile"}
        return self.settings.get(f"model_{provider}",
                                 defaults.get(provider, ""))

    def _provider_changed(self, _event=None):
        self.model_var.set(self._saved_model())
        self.key_var.set("")
        self._refresh_key_status()

    def _stored_key(self, provider=None):
        provider = provider or self.provider_var.get()
        return decrypt_secret(self.settings.get(f"key_{provider}", {}))

    def _refresh_key_status(self):
        provider = self.provider_var.get()
        if self._stored_key(provider):
            self.key_status_var.set(
                f"Đã có khóa {provider} lưu mã hóa trên máy này "
                "(để trống ô khóa để dùng khóa đã lưu).")
        else:
            self.key_status_var.set(
                f"Chưa lưu khóa {provider}. Nhập khóa rồi bấm Lưu, "
                "hoặc dùng phân tích offline.")

    def _current_key(self):
        typed = self.key_var.get().strip()
        return typed or self._stored_key()

    def on_save_key(self):
        provider = self.provider_var.get()
        key = self.key_var.get().strip()
        if not key:
            messagebox.showinfo(APP_NAME, "Hãy nhập khóa API trước.")
            return
        if not IS_WINDOWS:
            messagebox.showwarning(
                APP_NAME, "DPAPI chỉ có trên Windows; khóa không được lưu "
                          "trên nền tảng này.")
            return
        self.settings["provider"] = provider
        self.settings[f"model_{provider}"] = self.model_var.get().strip()
        self.settings[f"key_{provider}"] = encrypt_secret(key)
        save_settings(self.settings)
        self.key_var.set("")
        self._refresh_key_status()
        self.log(f"Đã lưu khóa {provider} mã hóa DPAPI (không ghi giá trị khóa).")

    def on_test_key(self):
        provider = self.provider_var.get()
        model = self.model_var.get().strip()
        key = self._current_key()
        if not key:
            messagebox.showinfo(APP_NAME, "Chưa có khóa API.")
            return

        def work():
            reply = test_ai_key(provider, model, key)
            self.log(f"Kiểm tra khóa {provider}/{model}: AI trả lời "
                     f"“{reply}”. Khóa dùng được.")
            self.queue.put(("status", "Khóa API dùng được"))
        self.run_worker(work)

    def _show_ai_result(self, text, metadata):
        warnings = validate_ai_paths(text, collect_scanned_paths(metadata))
        flagged = [(p, s) for p, s in warnings if s != "có trong dữ liệu quét"]
        self.ai_text.delete("1.0", "end")
        self.ai_text.insert("end", text)
        if flagged:
            self.ai_text.insert(
                "end", "\n\n--- KIỂM TRA ĐƯỜNG DẪN AI NHẮC TỚI ---\n")
            for path, status in flagged:
                self.ai_text.insert("end", f"⚠ {status}: {path}\n")
            self.ai_text.insert(
                "end", "Các mục trên bị gắn cờ; chương trình không xóa "
                       "theo lời AI. Việc xóa chỉ qua tab Tổng quan & "
                       "Dọn rác với danh sách trắng.")
        self.ai_text.see("1.0")

    def on_ai_analyze(self):
        provider = self.provider_var.get()
        model = self.model_var.get().strip()
        key = self._current_key()
        if not key:
            messagebox.showinfo(
                APP_NAME, "Chưa có khóa API. Hãy nhập khóa miễn phí của "
                          "bạn, hoặc dùng phân tích offline.")
            return
        self.settings["provider"] = provider
        self.settings[f"model_{provider}"] = model
        save_settings(self.settings)

        def work():
            self.metadata = deep_scan_metadata(
                progress=lambda t: self.queue.put(("status", t)))
            self.queue.put(("status", f"Đang gửi siêu dữ liệu cho "
                                      f"{provider}/{model} phân tích…"))
            text = call_ai(provider, model, key, self.metadata)
            self.log("AI phân tích xong (chỉ văn bản cố vấn, không tự xóa).")
            self.queue.put(("status", "AI phân tích xong"))
            self.root.after(0, lambda: self._show_ai_result(
                text, self.metadata))
        self.run_worker(work)

    def on_offline_analyze(self):
        def work():
            self.metadata = deep_scan_metadata(
                progress=lambda t: self.queue.put(("status", t)))
            text = offline_analysis(self.metadata)
            self.log("Phân tích offline theo quy tắc xong (không phải AI).")
            self.queue.put(("status", "Phân tích offline xong"))
            self.root.after(0, lambda: self._show_ai_result(
                text, self.metadata))
        self.run_worker(work)

    # -- tab Zalo backup ---------------------------------------------------
    def _build_zalo_tab(self):
        ttk.Label(
            self.tab_zalo,
            text="Mặc định: GIỮ NGUYÊN media Zalo trên ổ C:. Chỉ khi bạn "
                 "bấm nút và xác nhận, chương trình mới sao chép media "
                 "sang ổ Backup, kiểm chứng đủ file, tạo junction để Zalo "
                 "vẫn dùng như cũ, và giữ bản gốc để bạn kiểm tra. "
                 "Database lịch sử chat được sao lưu kèm (chỉ copy).",
            wraplength=980, justify="left").pack(anchor="w", pady=4)
        self.zalo_status_var = tk.StringVar(value="Đang kiểm tra trạng thái…")
        ttk.Label(self.tab_zalo, textvariable=self.zalo_status_var,
                  justify="left").pack(anchor="w", pady=4)
        form = ttk.Frame(self.tab_zalo)
        form.pack(fill="x", pady=6)
        ttk.Label(form, text="Ký tự ổ Backup (để trống để tự tìm nhãn "
                             "Backup):").pack(side="left")
        self.backup_letter_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.backup_letter_var,
                  width=6).pack(side="left", padx=4)
        ttk.Button(form, text="Làm mới trạng thái",
                   command=self.refresh_zalo_status).pack(side="left", padx=4)
        buttons = ttk.Frame(self.tab_zalo)
        buttons.pack(fill="x", pady=6)
        ttk.Button(buttons, text="Giai đoạn 1: Sao chép + kiểm chứng + "
                                 "tạo junction (giữ bản gốc)",
                   command=self.on_zalo_phase1).pack(side="left", padx=2)
        ttk.Button(buttons, text="Giai đoạn 2: Xóa bản gốc media.old "
                                 "(sau khi đã kiểm tra Zalo)",
                   command=self.on_zalo_phase2).pack(side="left", padx=2)
        ttk.Label(
            self.tab_zalo,
            text="Lưu ý: nếu ổ Backup là USB rời, phải luôn cắm ổ và giữ "
                 "nguyên ký tự ổ mỗi lần dùng Zalo; rút ổ ra thì media "
                 "không xem được cho tới khi cắm lại. Ổ Backup cần trống "
                 "tối thiểu bằng media + Database + 2 GB biên an toàn. "
                 "Hãy đóng Zalo hoàn toàn trước cả hai giai đoạn.",
            wraplength=980, justify="left").pack(anchor="w", pady=4)
        self.refresh_zalo_status()

    def refresh_zalo_status(self):
        def work():
            zalo_data, media, database = zalo_paths()
            media_size, media_count = measure_folder(media)
            db_size, _ = measure_folder(database)
            if is_junction(media):
                state = (f"Media đã là junction trỏ tới "
                         f"{junction_target(media) or '(không đọc được)'}; "
                         f"đích có {media_count} file, "
                         f"{fmt_bytes(media_size)}.")
                olds = [p for p in zalo_data.iterdir()
                        if p.is_dir() and p.name.startswith("media.old-")] \
                    if zalo_data.is_dir() else []
                if olds:
                    state += (" Bản gốc còn trên ổ C:: "
                              + ", ".join(p.name for p in olds)
                              + ". Kiểm tra Zalo xong thì chạy giai đoạn 2.")
                else:
                    state += " Không còn bản gốc trên ổ C:."
            else:
                state = (f"Media đang nằm trên ổ C:: {media_count} file, "
                         f"{fmt_bytes(media_size)}. Database: "
                         f"{fmt_bytes(db_size)}. Chưa chuyển gì.")
            drives = "; ".join(
                f"{letter}: {label} trống {fmt_bytes(free)}"
                for letter, label, _t, free, _dt in fixed_drives()
                if letter != "C")
            text = state + ("\nỔ khác C: " + drives if drives
                            else "\nChưa thấy ổ nào khác C:.")
            self.root.after(0, lambda: self.zalo_status_var.set(text))
        threading.Thread(target=work, daemon=True).start()

    def on_zalo_phase1(self):
        letter = self.backup_letter_var.get().strip() or None
        if not messagebox.askyesno(
                APP_NAME,
                "Sao chép Zalo media sang ổ Backup, kiểm chứng, rồi tạo "
                "junction?\n\nBản gốc trên ổ C: vẫn được giữ (media.old-…) "
                "để bạn kiểm tra Zalo trước khi xóa ở giai đoạn 2. "
                "Hãy đóng Zalo hoàn toàn trước. Quá trình có thể mất "
                "10–60 phút tùy tốc độ ổ Backup."):
            return

        def work():
            result = zalo_backup_phase1(
                letter, self.log,
                progress=lambda t: self.queue.put(("status", t)))
            self.log(f"Giai đoạn 1 xong: {result['count']} file, "
                     f"{fmt_bytes(result['size'])} tại {result['dest']}.")
            self.queue.put(("status", "Giai đoạn 1 xong — hãy kiểm tra Zalo"))
        self.run_worker(work, on_done=self.refresh_zalo_status)

    def on_zalo_phase2(self):
        if not messagebox.askyesno(
                APP_NAME,
                "Xóa bản gốc media.old trên ổ C: để giải phóng dung lượng?\n\n"
                "Chỉ làm khi bạn đã mở Zalo kiểm tra ảnh/video/file cũ "
                "xem được bình thường và ổ Backup đang cắm đúng ký tự. "
                "Hãy đóng Zalo hoàn toàn trước."):
            return

        def work():
            freed = zalo_backup_phase2(self.log)
            self.log(f"Giai đoạn 2 xong, giải phóng {fmt_bytes(freed)}.")
            self.queue.put(("status", "Giai đoạn 2 xong"))
        self.run_worker(work, on_done=self.refresh_zalo_status)

    # -- tab nhật ký -------------------------------------------------------
    def _build_log_tab(self):
        buttons = ttk.Frame(self.tab_log)
        buttons.pack(fill="x", pady=4)
        ttk.Button(buttons, text="Lưu nhật ký ra Desktop",
                   command=self.on_save_log).pack(side="left", padx=2)
        ttk.Button(buttons, text="Xóa màn hình nhật ký",
                   command=lambda: self.log_text.delete("1.0", "end")
                   ).pack(side="left", padx=2)
        self.log_text = tk.Text(self.tab_log, wrap="word",
                                font=("Consolas", 10))
        self.log_text.pack(fill="both", expand=True)

    def on_save_log(self):
        desktop = home_dir() / "Desktop"
        if not desktop.is_dir():
            desktop = home_dir()
        path = desktop / "Ket-qua-don-rac-an-toan.txt"
        path.write_text(self.log_text.get("1.0", "end"), encoding="utf-8")
        self.log(f"Đã lưu nhật ký: {path}")
        messagebox.showinfo(APP_NAME, f"Đã lưu nhật ký:\n{path}")


def main():
    if tk is None:
        print("Thiếu Tkinter; không mở được giao diện.")
        return 1
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

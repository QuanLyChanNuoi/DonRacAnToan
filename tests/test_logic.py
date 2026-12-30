#!/usr/bin/env python3
"""Kiểm thử logic thuần của Dọn Rác An Toàn (chạy trên Linux/Windows)."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import don_rac_an_toan as app


class TestFormatBytes(unittest.TestCase):
    def test_units(self):
        self.assertEqual(app.fmt_bytes(0), "0 B")
        self.assertTrue(app.fmt_bytes(2048).endswith("KB"))
        self.assertTrue(app.fmt_bytes(5 * 1024 ** 2).endswith("MB"))
        self.assertTrue(app.fmt_bytes(44.49 * 1024 ** 3).endswith("GB"))


class TestForbiddenPath(unittest.TestCase):
    def test_system_zones(self):
        for path in (
            r"C:\Windows\System32\drivers\etc\hosts",
            r"C:\Windows\Installer\abc.msi",
            r"C:\Windows\WinSxS\amd64_x\file.dll",
            r"C:\pagefile.sys",
            r"C:\ProgramData\Package Cache\{guid}\Setup.msi",
            r"C:\Windows\Prefetch\APP.pf",
        ):
            self.assertTrue(app.is_forbidden_path(path), path)

    def test_zalo_media_and_database(self):
        base = r"C:\Users\AiDo\AppData\Roaming\ZaloData"
        self.assertTrue(app.is_forbidden_path(base + r"\media\123\anh.jpg"))
        self.assertTrue(app.is_forbidden_path(base + r"\media"))
        self.assertTrue(app.is_forbidden_path(base + r"\Database\chat.db"))
        self.assertFalse(app.is_forbidden_path(base + r"\media\temp\x.tmp"))
        self.assertFalse(app.is_forbidden_path(
            base + r"\media\update\ZaloModule.zip"))
        self.assertTrue(app.is_forbidden_path(
            base + r"\media\update\khong-phai-zip.exe"))
        self.assertFalse(app.is_forbidden_path(base + r"\Cache\data_0"))

    def test_browser_profiles(self):
        base = r"C:\Users\AiDo\AppData\Local\Google\Chrome\User Data"
        self.assertTrue(app.is_forbidden_path(base + r"\Default"))
        self.assertTrue(app.is_forbidden_path(base + r"\Profile 1"))
        self.assertTrue(app.is_forbidden_path(base + r"\Default\Cookies"))
        self.assertTrue(app.is_forbidden_path(base + r"\Default\Login Data"))
        self.assertTrue(app.is_forbidden_path(base + r"\Default\History"))
        self.assertFalse(app.is_forbidden_path(
            base + r"\Default\Cache\Cache_Data\data_0"))
        self.assertFalse(app.is_forbidden_path(
            base + r"\Profile 4\Code Cache\js\index-dir\the-real-index"))
        self.assertFalse(app.is_forbidden_path(
            base + r"\Default\GPUCache\data_0"))

    def test_onedrive(self):
        self.assertTrue(app.is_forbidden_path(
            r"C:\Users\AiDo\OneDrive\Tai lieu\file.docx"))
        self.assertTrue(app.is_forbidden_path(
            r"C:\Users\AiDo\OneDrive - Hoang Phuc\file.xlsx"))

    def test_allowed_cache_paths(self):
        for path in (
            r"C:\Windows\SoftwareDistribution\Download\abc\update.cab",
            r"C:\Windows\Temp\old.tmp",
            r"C:\Program Files (x86)\Google\GoogleUpdater\crx_cache\x.crx",
            r"C:\Users\AiDo\AppData\Local\Temp\old.tmp",
            r"C:\Users\AiDo\AppData\Local\Programs\Zalo\Zalo-26.9.10\Zalo.exe",
        ):
            self.assertFalse(app.is_forbidden_path(path), path)


class TestAgeFilter(unittest.TestCase):
    def test_age(self):
        now = time.time()
        self.assertTrue(app.is_age_eligible(now - 2 * 86400, 1, now))
        self.assertFalse(app.is_age_eligible(now - 3600, 1, now))
        self.assertTrue(app.is_age_eligible(now - 8 * 86400, 7, now))
        self.assertFalse(app.is_age_eligible(now - 6 * 86400, 7, now))


class TestOldZaloVersions(unittest.TestCase):
    def test_keep_newest(self):
        entries = [("Zalo-26.9.10", 100, "a"), ("Zalo-26.12.20", 300, "b"),
                   ("Zalo-26.12.10", 200, "c"), ("resources", 999, "d")]
        old, newest = app.select_old_zalo_versions(entries)
        self.assertEqual(newest[0], "Zalo-26.12.20")
        self.assertEqual({e[0] for e in old},
                         {"Zalo-26.9.10", "Zalo-26.12.10"})

    def test_single_version(self):
        old, newest = app.select_old_zalo_versions(
            [("Zalo-26.12.20", 300, "b")])
        self.assertEqual(old, [])
        self.assertEqual(newest[0], "Zalo-26.12.20")


class TestEmptyFolders(unittest.TestCase):
    def test_nested_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a" / "b" / "c").mkdir(parents=True)
            (root / "co-file").mkdir()
            (root / "co-file" / "x.txt").write_text("x")
            (root / "cha" / "con-trong").mkdir(parents=True)
            (root / "cha" / "file.txt").write_text("x")
            empty = {p.name for p in app.find_empty_folders(root)}
            self.assertEqual(empty, {"a", "b", "c", "con-trong"})
            self.assertNotIn(root, app.find_empty_folders(root))

    def test_hidden_not_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".hidden").mkdir()
            (root / "thuong").mkdir()
            empty = {p.name for p in app.find_empty_folders(root)}
            self.assertIn("thuong", empty)
            self.assertNotIn(".hidden", empty)


class TestRedaction(unittest.TestCase):
    def test_redact_username(self):
        home = r"C:\Users\Test User"
        data = {"path": home + r"\AppData\Roaming\ZaloData",
                "nested": [{"p": "C:/Users/Test User/Downloads"}]}
        out = app.redact_metadata(data, home=home)
        text = str(out)
        self.assertNotIn("Test User", text)
        self.assertIn("%USERPROFILE%", text)


class TestAiPathValidation(unittest.TestCase):
    def test_flags(self):
        scanned = [r"C:\Users\AiDo\AppData\Roaming\ZaloData",
                   r"C:\Windows\SoftwareDistribution"]
        text = ("Xóa C:\\Windows\\System32\\x.dll và "
                "C:\\ThuMucBia\\rac.tmp, cân nhắc "
                "C:\\Users\\AiDo\\AppData\\Roaming\\ZaloData.")
        results = dict(app.validate_ai_paths(text, scanned))
        self.assertEqual(results[r"C:\Windows\System32\x.dll"], "VÙNG CẤM")
        self.assertIn("KHÔNG có", results[r"C:\ThuMucBia\rac.tmp"])
        self.assertEqual(
            results[r"C:\Users\AiDo\AppData\Roaming\ZaloData"],
            "có trong dữ liệu quét")


class TestScanAndDeleteSafety(unittest.TestCase):
    def test_delete_group_skips_forbidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "old.tmp"
            victim.write_bytes(b"x" * 10)
            group = app.CleanGroup(
                "t", "Thử", "", files=[
                    (str(victim), 10),
                    (r"C:\Windows\System32\khong-duoc-xoa.dll", 5),
                ])
            logs = []
            deleted, freed, skipped = app.delete_group(group, logs.append)
            self.assertEqual((deleted, freed, skipped), (1, 10, 1))
            self.assertFalse(victim.exists())

    def test_offline_analysis_labels_not_ai(self):
        metadata = {"drives": [{"letter": "C", "label": "", "total": 100,
                                 "free": 10, "type": 3}],
                    "appdata_roaming_top": [], "appdata_local_top": [],
                    "zalo_media": {}, "hibernate_enabled": False,
                    "pending_reboot": False}
        text = app.offline_analysis(metadata)
        self.assertIn("không phải AI", text)


if __name__ == "__main__":
    unittest.main()

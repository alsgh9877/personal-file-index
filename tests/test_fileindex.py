"""가상 폴더로만 검증한다. 실제 개인 폴더는 건드리지 않는다."""
import csv
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fileindex as fi  # noqa: E402


def tree_fingerprint(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            out[str(p)] = (hashlib.sha256(p.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns)
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "가상폴더"
        self.db = base / "idx" / "index.sqlite3"
        r = self.root
        (r / "10_논문_한국사").mkdir(parents=True)
        (r / "취업" / "백제").mkdir(parents=True)
        (r / "사진").mkdir()
        (r / "dev" / "proj").mkdir(parents=True)
        (r / ".ssh").mkdir()
        (r / "금융자료").mkdir()
        (r / "dev" / "proj" / "node_modules").mkdir()
        (r / "10_논문_한국사" / "한국사_논문_초안.hwpx").write_bytes(b"thesis draft v1")
        (r / "10_논문_한국사" / "참고문헌.pdf").write_bytes(b"refs" * 100)
        (r / "취업" / "백제" / "자기소개서_최종.hwpx").write_bytes(b"cover letter")
        (r / "취업" / "백제" / "자기소개서_최종_복사본.hwpx").write_bytes(b"cover letter")  # 중복
        (r / "사진" / "IMG_0001.jpg").write_bytes(b"\xff\xd8" + b"p" * 5000)
        (r / "사진" / "IMG_0001(1).jpg").write_bytes(b"\xff\xd8" + b"p" * 5000)  # 중복
        (r / "사진" / "IMG_0001(2).jpg").write_bytes(b"\xff\xd8" + b"p" * 5000)  # 중복
        (r / "사진" / "IMG_0002.jpg").write_bytes(b"\xff\xd8" + b"q" * 5000)  # 같은 크기, 다른 내용
        (r / "사진" / "여행.mp4").write_bytes(b"v" * 300)
        (r / "dev" / "proj" / "main.py").write_text("print('hi')", encoding="utf-8")
        (r / "dev" / "proj" / ".env").write_text("SECRET=x", encoding="utf-8")
        (r / "dev" / "proj" / "node_modules" / "lib.js").write_text("x", encoding="utf-8")
        (r / ".ssh" / "id_ed25519").write_text("PRIVATE", encoding="utf-8")
        (r / "금융자료" / "계좌.xlsx").write_bytes(b"money")
        (r / "server.pem").write_text("KEY", encoding="utf-8")
        self.cfg = {"exclude": [], "tags": {"논문": ["*논문*"], "취업": ["\\취업\\"], "개발": ["\\dev\\"]},
                    "max_files": 1000}
        self.con = fi.connect(self.db)

    def tearDown(self):
        self.con.close()
        self.tmp.cleanup()

    def paths(self):
        return {Path(r["path"]).name for r in self.con.execute("SELECT path FROM files")}


class TestScan(Base):
    def test_scan_records_metadata_and_excludes_sensitive(self):
        c = fi.scan(self.con, self.root, self.cfg)
        names = self.paths()
        self.assertEqual(c["added"], 10)
        for bad in ("id_ed25519", "계좌.xlsx", ".env", "server.pem", "lib.js"):
            self.assertNotIn(bad, names, bad)
        row = self.con.execute("SELECT * FROM files WHERE name='참고문헌.pdf'").fetchone()
        self.assertEqual(row["ext"], "pdf")
        self.assertEqual(row["size"], 400)
        self.assertEqual(row["category"], "문서")
        self.assertTrue(row["mtime"] > 0 and row["ctime"] > 0)
        cats = {r["name"]: r["category"] for r in self.con.execute("SELECT name, category FROM files")}
        self.assertEqual(cats["IMG_0001.jpg"], "사진")
        self.assertEqual(cats["여행.mp4"], "영상")
        self.assertEqual(cats["main.py"], "개발코드")

    def test_incremental_new_changed_deleted(self):
        fi.scan(self.con, self.root, self.cfg)
        (self.root / "10_논문_한국사" / "한국사_논문_초안.hwpx").write_bytes(b"thesis draft v2 longer")
        (self.root / "사진" / "여행.mp4").unlink()
        (self.root / "새문서.txt").write_text("new", encoding="utf-8")
        c = fi.scan(self.con, self.root, self.cfg)
        self.assertEqual((c["added"], c["updated"], c["removed"]), (1, 1, 1))
        self.assertEqual(c["unchanged"], 8)
        self.assertNotIn("여행.mp4", self.paths())
        c3 = fi.scan(self.con, self.root, self.cfg)
        self.assertEqual((c3["added"], c3["updated"], c3["removed"]), (0, 0, 0))

    def test_newly_excluded_files_are_removed_from_index(self):
        fi.scan(self.con, self.root, self.cfg)
        cfg = dict(self.cfg, exclude=["사진"])
        c = fi.scan(self.con, self.root, cfg)
        self.assertEqual(c["removed"], 5)
        self.assertFalse(any(n.startswith("IMG_") for n in self.paths()))

    def test_truncated_scan_does_not_delete(self):
        fi.scan(self.con, self.root, self.cfg)
        c = fi.scan(self.con, self.root, self.cfg, max_files=2)
        self.assertEqual(c["truncated"], 1)
        self.assertEqual(c["removed"], 0)
        self.assertEqual(len(self.paths()), 10)

    def test_root_safety(self):
        drive = Path(os.path.abspath(os.sep))
        with self.assertRaises(ValueError):
            fi.check_root(drive)
        with self.assertRaises(ValueError):
            fi.check_root(Path.home())
        if os.path.isdir(r"C:\Windows"):
            with self.assertRaises(ValueError):
                fi.check_root(Path(r"C:\Windows\System32"))
        with self.assertRaises(ValueError):
            fi.check_root(self.root / "없는폴더")

    def test_sensitive_root_and_service_keys_rejected(self):
        # 교차검증 I-01: 민감 폴더를 루트로 직접 지정해도 거부
        for sub in (".ssh", "금융자료"):
            with self.assertRaises(ValueError):
                fi.scan(self.con, self.root / sub, self.cfg)
        with self.assertRaises(ValueError):
            fi.scan(self.con, self.root / "사진", dict(self.cfg, exclude=["사진"]))
        hw = self.root / "HomeWake"
        hw.mkdir()
        for n in (".homewake-access-key", ".homewake-agent-key", "gmail.json", "naver.json",
                  "notices.sqlite3", "my_service_account.json", "api-key"):
            (hw / n).write_text("x", encoding="utf-8")
        (hw / "server.py").write_text("x", encoding="utf-8")
        c = fi.scan(self.con, hw, self.cfg)
        self.assertEqual(c["added"], 1)
        self.assertEqual({Path(r["path"]).name for r in self.con.execute("SELECT path FROM files")}, {"server.py"})

    def test_root_filter_needs_separator_and_csv_is_formula_safe(self):
        (self.root / "anti").mkdir()
        (self.root / "anti-app").mkdir()
        (self.root / "anti" / "a.txt").write_text("1", encoding="utf-8")
        (self.root / "anti-app" / "=HYPERLINK(1).txt").write_text("1", encoding="utf-8")
        fi.scan(self.con, self.root, self.cfg)
        self.assertEqual({r["name"] for r in fi.search(self.con, "", root=str(self.root / "anti"))}, {"a.txt"})
        self.assertEqual(fi.csv_safe("=HYPERLINK(1).txt"), "'=HYPERLINK(1).txt")
        self.assertEqual(fi.csv_safe("보통이름.txt"), "보통이름.txt")

    def test_originals_untouched(self):
        before = tree_fingerprint(self.root)
        fi.scan(self.con, self.root, self.cfg)
        fi.hash_files(self.con, all_files=True)
        fi.duplicates(self.con)
        fi.search(self.con, "논문")
        self.assertEqual(before, tree_fingerprint(self.root))


class TestHashDupes(Base):
    def test_only_size_collisions_hashed_and_dupes_reported(self):
        fi.scan(self.con, self.root, self.cfg)
        r = fi.hash_files(self.con)
        # 같은 크기: jpg 4개(5002B), 자소서 2개 → 6개만 계산
        self.assertEqual(r["hashed"], 6)
        d = fi.duplicates(self.con)
        self.assertEqual(d["group_count"], 2)
        top = d["groups"][0]
        self.assertEqual(top["count"], 3)
        self.assertEqual(top["reclaimable"], 5002 * 2)
        self.assertEqual(d["reclaimable_total"], 5002 * 2 + len(b"cover letter"))
        self.assertEqual(top["sha256"], hashlib.sha256(b"\xff\xd8" + b"p" * 5000).hexdigest())
        self.assertEqual(d["pending_hash"], 0)
        # 두 번째 실행은 캐시 재사용
        self.assertEqual(fi.hash_files(self.con)["hashed"], 0)

    def test_changed_file_invalidates_hash(self):
        fi.scan(self.con, self.root, self.cfg)
        fi.hash_files(self.con)
        p = self.root / "사진" / "IMG_0001(2).jpg"
        p.write_bytes(b"\xff\xd8" + b"z" * 5000)
        fi.scan(self.con, self.root, self.cfg)
        d = fi.duplicates(self.con)
        self.assertEqual(d["groups"][0]["count"], 2)  # 무효화된 해시는 집계 제외
        self.assertEqual(d["pending_hash"], 1)
        fi.hash_files(self.con)
        self.assertEqual(fi.duplicates(self.con)["groups"][0]["count"], 2)

    def test_cloud_only_files_are_never_read(self):
        fi.scan(self.con, self.root, self.cfg)
        orig = fi._is_cloud
        opened = []
        real_sha = fi.sha256_file
        fi._is_cloud = lambda st: True
        fi.sha256_file = lambda p: opened.append(p) or real_sha(p)
        try:
            r = fi.hash_files(self.con)
        finally:
            fi._is_cloud, fi.sha256_file = orig, real_sha
        self.assertEqual(opened, [])
        self.assertEqual(r["skipped_cloud"], 6)

    def test_google_drive_virtual_volume_is_never_read(self):
        """Drive for desktop 가상 드라이브는 온라인 전용도 Normal 속성 → 볼륨 레이블로 판별해 내용을 읽지 않는다."""
        orig_label, real_sha = fi._volume_label, fi.sha256_file
        fi._volume_cache.clear()
        fi._volume_label = lambda d: "Google Drive"
        opened = []
        fi.sha256_file = lambda p: opened.append(p) or real_sha(p)
        try:
            fi.scan(self.con, self.root, self.cfg)
            cloud = self.con.execute("SELECT COUNT(*) FROM files WHERE cloud_only=1").fetchone()[0]
            total = self.con.execute("SELECT COUNT(*) FROM files").fetchone()[0]
            r = fi.hash_files(self.con)
        finally:
            fi._volume_label, fi.sha256_file = orig_label, real_sha
            fi._volume_cache.clear()
        self.assertEqual(cloud, total)               # 스캔 단계에서 전부 '내용 미열람' 표시
        self.assertEqual(opened, [])                 # 해시 계산 시 한 번도 열지 않음
        self.assertEqual(r["hashed"], 0)
        self.assertFalse(fi.on_virtual_drive(r"\\server\share\x"))  # 네트워크 경로는 판별 대상 아님

    def test_import_existing_hash_list(self):
        fi.scan(self.con, self.root, self.cfg)
        p1 = self.root / "사진" / "IMG_0001.jpg"
        p2 = self.root / "사진" / "IMG_0001(1).jpg"
        h = hashlib.sha256(p1.read_bytes()).hexdigest()
        lst = Path(self.tmp.name) / "photo_hashes.csv"
        with open(lst, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["경로", "해시", "크기"])
            w.writerow([str(p1), h, p1.stat().st_size])
            w.writerow([str(p2), h, 999])  # 크기 불일치 → 버림
            w.writerow([str(self.root / "없음.jpg"), h, 1])
            w.writerow([str(p1), "nothex", 1])
        r = fi.import_hashes(self.con, str(lst), "경로", "해시", "크기")
        self.assertEqual((r["matched"], r["size_mismatch"], r["not_indexed"], r["bad_hash"]), (1, 1, 1, 1))
        src = self.con.execute("SELECT hash_source FROM files WHERE name='IMG_0001.jpg'").fetchone()[0]
        self.assertEqual(src, "import:photo_hashes.csv")
        # 가져온 해시는 다시 계산하지 않음
        r2 = fi.hash_files(self.con)
        self.assertEqual(r2["hashed"], 5)


class TestSearch(Base):
    def setUp(self):
        super().setUp()
        fi.scan(self.con, self.root, self.cfg)

    def names(self, rows):
        return {r["name"] for r in rows}

    def test_korean_search_short_and_long(self):
        self.assertEqual(self.names(fi.search(self.con, "한국사")), {"한국사_논문_초안.hwpx", "참고문헌.pdf"})
        self.assertEqual(self.names(fi.search(self.con, "초안")), {"한국사_논문_초안.hwpx"})  # 2글자 → LIKE
        self.assertEqual(self.names(fi.search(self.con, "자기소개서 복사본")), {"자기소개서_최종_복사본.hwpx"})
        self.assertEqual(fi.search(self.con, '"; DROP TABLE files; --'), [])
        self.assertEqual(fi.search(self.con, "100%"), [])

    def test_filters(self):
        self.assertEqual(self.names(fi.search(self.con, "", category="영상")), {"여행.mp4"})
        self.assertEqual(self.names(fi.search(self.con, "", ext=[".PY"])), {"main.py"})
        self.assertEqual(self.names(fi.search(self.con, "", min_size=5000)), {f"IMG_000{x}.jpg" for x in "12"} | {"IMG_0001(1).jpg", "IMG_0001(2).jpg"})
        self.assertEqual(fi.search(self.con, "", after="2999-01-01"), [])
        self.assertEqual(len(fi.search(self.con, "", root=str(self.root / "사진"))), 5)

    def test_tags_config_and_manual(self):
        self.assertEqual(self.names(fi.search(self.con, "", tag="논문")), {"한국사_논문_초안.hwpx", "참고문헌.pdf"})
        self.assertEqual(self.names(fi.search(self.con, "", tag="개발")), {"main.py"})
        self.assertEqual(len(fi.search(self.con, "", tag="취업")), 2)
        self.con.execute("INSERT INTO tag_rules(tag, pattern) VALUES('사진정리', '*.jpg')")
        fi.retag(self.con, self.cfg)
        self.assertEqual(len(fi.search(self.con, "", tag="사진정리")), 4)
        # 수동 태그 규칙은 이후 새 파일에도 적용
        (self.root / "사진" / "IMG_0003.jpg").write_bytes(b"x")
        fi.scan(self.con, self.root, self.cfg)
        self.assertEqual(len(fi.search(self.con, "", tag="사진정리")), 5)

    def test_readonly_connection_cannot_write(self):
        self.con.close()
        ro = fi.connect_ro(self.db)
        try:
            self.assertTrue(fi.search(ro, "논문"))
            self.assertIn("files", fi.stats(ro))
            with self.assertRaises(sqlite3.OperationalError):
                ro.execute("DELETE FROM files")
        finally:
            ro.close()
        self.con = fi.connect(self.db)


class TestCliAndServer(Base):
    def test_cli_json_roundtrip(self):
        import contextlib
        import io
        self.con.close()
        cfgp = Path(self.tmp.name) / "cfg.json"
        cfgp.write_text(json.dumps(self.cfg, ensure_ascii=False), encoding="utf-8")
        base = ["--db", str(self.db), "--config", str(cfgp)]
        self.assertEqual(fi.main(base + ["scan", str(self.root)]), 0)
        self.assertEqual(fi.main(base + ["hash"]), 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(fi.main(base + ["dupes", "--json"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["group_count"], 2)
        out_csv = Path(self.tmp.name) / "dupes.csv"
        with contextlib.redirect_stdout(io.StringIO()):
            fi.main(base + ["dupes", "--csv", str(out_csv)])
        self.assertEqual(len(out_csv.read_text(encoding="utf-8-sig").splitlines()), 1 + 5)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fi.main(base + ["search", "논문", "--json"])
        self.assertEqual(len(json.loads(buf.getvalue())), 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fi.main(base + ["scan", os.path.abspath(os.sep)]), 2)
        self.con = fi.connect(self.db)

    def test_server_loopback_only_and_host_check(self):
        fi.scan(self.con, self.root, self.cfg)
        port = 18765 + os.getpid() % 1000
        th = threading.Thread(target=fi.serve, args=(self.db, port), daemon=True)
        th.start()
        time.sleep(0.5)
        url = f"http://127.0.0.1:{port}/api/search?q=%EB%85%BC%EB%AC%B8"
        data = json.loads(urllib.request.urlopen(url, timeout=5).read())
        self.assertEqual(len(data), 2)
        req = urllib.request.Request(url, headers={"Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 403)


class TestVersionsAndPresets(Base):
    """12/7 P1: 버전 구분·용도별 프리셋·최신만 보기."""

    def setUp(self):
        super().setUp()
        d = self.root / "취업" / "백제"
        for i, n in enumerate(["경력기술서_v1.hwpx", "경력기술서_v2.hwpx", "경력기술서_최종.hwpx"]):
            p = d / n
            p.write_bytes(n.encode())
            os.utime(p, (1_765_000_000 + i * 100, 1_765_000_000 + i * 100))
        (self.root / "dev" / "proj" / "README.md").write_text("# readme", encoding="utf-8")
        (self.root / "10_논문_한국사" / "기출_2025_한국사.pdf").write_bytes(b"exam")
        fi.scan(self.con, self.root, self.cfg)

    def test_version_key(self):
        cases = {"보고서_v2.hwpx": ("보고서", "v2"), "보고서 (1).pdf": ("보고서", "사본1"),
                 "자기소개서_최종_복사본.hwpx": ("자기소개서", "최종 복사본"), "자소서_수정3.docx": ("자소서", "수정3"),
                 "원서_20261205.pdf": ("원서", "20261205"), "IMG_0001.jpg": ("img 0001", ""),
                 "보고서 - 복사본.docx": ("보고서", "복사본"), "final.pdf": ("final", ""),
                 "논문_초안_v1.3.hwp": ("논문", "초안 v1.3")}
        for name, want in cases.items():
            self.assertEqual(fi.version_key(name), want, name)

    def test_search_marks_latest_version(self):
        rows = fi.search(self.con, "경력기술서")
        by = {r["name"]: r for r in rows}
        self.assertEqual(by["경력기술서_최종.hwpx"]["version_rank"], 1)
        self.assertTrue(by["경력기술서_최종.hwpx"]["is_latest"])
        self.assertEqual(by["경력기술서_v1.hwpx"]["version_rank"], 3)
        self.assertEqual({r["version_count"] for r in rows}, {3})
        latest = fi.api_search(self.con, {"q": "경력기술서", "latest": "1"})
        self.assertEqual([r["name"] for r in latest], ["경력기술서_최종.hwpx"])

    def test_subfolder_same_name_is_not_a_version(self):
        sub = self.root / "취업" / "백제" / "보관"
        sub.mkdir()
        (sub / "경력기술서_v9.hwpx").write_bytes(b"old copy in subfolder")
        fi.scan(self.con, self.root, self.cfg)
        top = [r for r in fi.search(self.con, "경력기술서") if Path(r["path"]).parent.name == "백제"]
        self.assertEqual({r["version_count"] for r in top}, {3})  # 하위 폴더 파일은 같은 묶음 아님

    def test_version_groups_report(self):
        gs = fi.version_groups(self.con, str(self.root))
        bases = {g["base"]: g for g in gs}
        self.assertEqual(bases["경력기술서"]["count"], 3)
        self.assertTrue(bases["경력기술서"]["latest"].endswith("경력기술서_최종.hwpx"))
        self.assertEqual(bases["img 0001"]["count"], 3)  # IMG_0001, (1), (2)
        self.assertEqual(bases["자기소개서"]["count"], 2)

    def test_pfi03_different_extensions_are_separate_groups(self):
        d = self.root / "취업" / "백제"
        (d / "직무계획서_v1.hwpx").write_bytes(b"a")
        (d / "직무계획서_v2.pdf").write_bytes(b"b")
        fi.scan(self.con, self.root, self.cfg)
        rows = {r["name"]: r for r in fi.search(self.con, "직무계획서")}
        self.assertEqual(rows["직무계획서_v1.hwpx"]["version_count"], 1)
        self.assertEqual(rows["직무계획서_v2.pdf"]["version_count"], 1)
        self.assertNotIn("직무계획서", {g["base"] for g in fi.version_groups(self.con, str(self.root))})

    def test_pfi04_version_number_beats_newer_mtime(self):
        d = self.root / "취업" / "백제"
        for n, t in (("수행계획_v2.hwpx", 1_765_000_000), ("수행계획_v1.hwpx", 1_765_900_000),   # v1을 나중에 복사
                     ("수행계획_v3_초안.hwpx", 1_765_000_100)):
            (d / n).write_bytes(n.encode())
            os.utime(d / n, (t, t))
        fi.scan(self.con, self.root, self.cfg)
        rank = {r["name"]: r["version_rank"] for r in fi.search(self.con, "수행계획")}
        self.assertEqual(rank, {"수행계획_v3_초안.hwpx": 1, "수행계획_v2.hwpx": 2, "수행계획_v1.hwpx": 3})
        g = next(g for g in fi.version_groups(self.con, str(self.root)) if g["base"] == "수행계획")
        self.assertTrue(g["latest"].endswith("수행계획_v3_초안.hwpx"))
        # 날짜 접미와 사본: 날짜가 늦은 쪽, 같은 판이면 원본이 사본보다 앞
        self.assertGreater(fi.version_order("20261205", 0), fi.version_order("20261130", 9e9))
        self.assertGreater(fi.version_order("v2", 0), fi.version_order("v2 사본1", 9e9))

    def test_presets(self):
        names = lambda p: {r["name"] for r in fi.search(self.con, "", preset=fi.preset_of(p), limit=100)}
        self.assertIn("한국사_논문_초안.hwpx", names("논문"))
        self.assertNotIn("main.py", names("논문"))
        self.assertEqual(names("기출"), {"기출_2025_한국사.pdf"})
        self.assertTrue({"자기소개서_최종.hwpx", "경력기술서_v2.hwpx"} <= names("원서"))
        self.assertEqual(names("개발문서"), {"README.md"})
        self.assertIn("error", fi.api_search(self.con, {"preset": "없는것"}))
        cfg_path = Path(self.tmp.name) / "cfg.json"
        cfg_path.write_text(json.dumps({"presets": {"백제": {"ext": ["hwpx"], "any": ["백제"]}}}, ensure_ascii=False),
                            encoding="utf-8")
        custom = fi.load_config(str(cfg_path))  # 설정 파일에서 프리셋이 실제로 읽혀야 함
        self.assertIn("경력기술서_v1.hwpx", {r["name"] for r in fi.search(self.con, "", preset=fi.preset_of("백제", custom))})


class TestEverythingBackend(Base):
    """Everything(es.exe)은 PC 전체를 색인하므로, 결과를 승인 roots·제외 규칙으로 다시 거른다."""

    def fake(self, lines, code=0, err=b""):
        calls = []

        def run(cmd):
            calls.append(cmd)
            return code, ("\n".join(lines)).encode("utf-8"), err
        return run, calls

    def test_filters_out_of_scope_and_sensitive(self):
        r = str(self.root)
        lines = ['Filename,Size,Date Modified',
                 f'"{r}\\취업\\백제\\자기소개서_최종.hwpx",12,2026-12-06T10:00:00',
                 f'"{r}\\.ssh\\id_ed25519",7,2026-12-06T10:00:00',
                 f'"{r}\\금융자료\\계좌.xlsx",5,2026-12-06T10:00:00',
                 f'"{r}-other\\outside.txt",1,2026-12-06T10:00:00',
                 '"C:\\Windows\\win.ini",1,2026-12-06T10:00:00',
                 f'"{r}\\dev\\proj\\main.py",11,2026-12-07T09:00:00']
        run, calls = self.fake(lines)
        rows = fi.everything_search("자기 main", [r], self.cfg, 10, es_path="es.exe", runner=run)
        self.assertEqual([Path(x["path"]).name for x in rows], ["main.py", "자기소개서_최종.hwpx"])
        cmd = calls[0]
        self.assertIn("-path", cmd)
        self.assertEqual(cmd[cmd.index("-path") + 1], str(self.root))
        self.assertIn("/a-d", cmd)
        self.assertTrue(all(x["backend"] == "everything" for x in rows))

    def test_refuses_without_roots_or_sensitive_root(self):
        run, calls = self.fake([])
        with self.assertRaises(ValueError):
            fi.everything_search("x", [], self.cfg, es_path="es.exe", runner=run)
        with self.assertRaises(ValueError):
            fi.everything_search("x", [str(self.root / ".ssh")], self.cfg, es_path="es.exe", runner=run)
        self.assertEqual(calls, [])  # 거부되면 es.exe를 실행하지도 않음

    def test_pfi01_junction_escape_is_blocked(self):
        """교차검증 PFI-01: 승인 루트 안의 정션이 밖(민감 폴더 포함)을 가리키면 결과에서 버린다."""
        import subprocess
        outside = Path(self.tmp.name) / "외부_비공개"
        outside.mkdir()
        (outside / "비밀메모.txt").write_text("outside", encoding="utf-8")
        link = self.root / "취업" / "바로가기"
        rc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True).returncode
        if rc != 0 or not link.exists():
            self.skipTest("정션을 만들 수 없는 환경")
        r = str(self.root)
        lines = ['Filename,Size,Date Modified',
                 f'"{r}\\취업\\바로가기\\비밀메모.txt",7,2026-12-07T10:00:00',
                 f'"{r}\\취업\\백제\\자기소개서_최종.hwpx",12,2026-12-06T10:00:00']
        run, _ = self.fake(lines)
        rows = fi.everything_search("메모", [r], self.cfg, 10, es_path="es.exe", runner=run)
        self.assertEqual([Path(x["path"]).name for x in rows], ["자기소개서_최종.hwpx"])
        self.assertIsNone(fi._contained_real_path(str(link / "비밀메모.txt"), self.root,
                                                  os.path.normcase(os.path.realpath(self.root)), fi.DEFAULT_EXCLUDES))
        # 정션 자체를 스캔 루트로 지정해도 실제 위치(외부)는 루트 바깥이므로 기존 스캔은 따라가지 않음
        fi.scan(self.con, self.root, self.cfg)
        self.assertNotIn("비밀메모.txt", self.paths())

    def test_pfi02_query_cannot_inject_es_flags(self):
        """교차검증 PFI-02: 검색어는 es.exe 옵션이 아니라 따옴표로 감싼 검색 문구로만 전달된다."""
        run, calls = self.fake(['Filename,Size,Date Modified'])
        fi.everything_search('-export-txt C:\\x.txt /a -path C:\\ 학예"직', [str(self.root)], self.cfg, 10,
                             es_path="es.exe", runner=run)
        cmd = calls[0]
        fixed = cmd.index("date-modified-descending") + 1
        terms = cmd[fixed:]
        self.assertEqual(terms, ['"-export-txt"', '"C:\\x.txt"', '"/a"', '"-path"', '"C:"', '"학예직"'])
        self.assertEqual(cmd.count("-path"), 1)                       # 사용자 -path로 범위를 바꿀 수 없음
        self.assertEqual(cmd[cmd.index("-path") + 1], str(self.root))
        # 실제 실행 명령줄: 검색어 따옴표는 원문 그대로(\" 로 바뀌면 es가 0건을 돌려줌 — 12/7 실측 회귀)
        line = fi.es_command_line(cmd)
        self.assertTrue(line.endswith('"-export-txt" "C:\\x.txt" "/a" "-path" "C:" "학예직"'))
        self.assertNotIn('\\"', line)

    def test_ipc_missing_raises_unavailable(self):
        run, _ = self.fake([], code=8, err=b"Error 8: Everything IPC not found. Please make sure Everything is running.")
        with self.assertRaises(fi.EverythingUnavailable):
            fi.everything_search("x", [str(self.root)], self.cfg, es_path="es.exe", runner=run)


class TestPolicyAndReadOnly(Base):
    def test_policy_check_cli(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ok = fi.main(["policy-check", str(self.root)])
            bad = fi.main(["policy-check", str(self.root / ".ssh"), "C:\\"])
        self.assertEqual((ok, bad), (0, 1))
        self.assertIn("[거부]", buf.getvalue())

    def test_no_destructive_calls_in_source(self):
        src = Path(fi.__file__).read_text(encoding="utf-8")
        for bad in ("os.remove(", "os.unlink(", "shutil.rmtree(", "os.rename(", "shutil.move(", ".unlink(",
                    "os.replace(", "send2trash"):
            self.assertNotIn(bad, src, bad)

    def test_search_paths_use_readonly_connection(self):
        fi.scan(self.con, self.root, self.cfg)
        ro = fi.connect_ro(self.db)
        try:
            fi.search(ro, "논문", preset=fi.preset_of("논문"))
            fi.version_groups(ro)
            with self.assertRaises(sqlite3.OperationalError):
                ro.execute("DELETE FROM files")
        finally:
            ro.close()


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Personal File Index — 개인 파일 검색·중복 탐지 도구 (읽기 전용).

원칙
- 원본 파일은 읽기만 한다. 삭제·이동·이름 변경 코드는 이 파일에 없다.
- 사용자가 지정한 폴더만 스캔한다. 드라이브 루트·홈 폴더 전체·시스템 폴더는 거부한다.
- 인증·비밀키·금융·건강 관련 이름의 폴더/파일은 기본 제외(이름조차 기록하지 않음).
- 클라우드 전용(온라인 전용) 파일은 내용을 읽지 않는다(Google Drive 대량 다운로드 방지).
- 외부 전송 없음. 로컬 웹 화면은 127.0.0.1 에만 바인딩한다.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sqlite3
import stat as stat_mod
import sys
from pathlib import Path

SCHEMA_VERSION = 1
DEFAULT_DB = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "PersonalFileIndex" / "index.sqlite3"
DEFAULT_MAX_FILES = 200_000
CHUNK = 1024 * 1024

# Windows 파일 특성: 클라우드 자리표시자(내용을 읽으면 다운로드가 일어남)
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CLOUD_MASK = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS

# 기본 제외: 경로의 어느 한 구성요소(폴더명·파일명)가 패턴과 맞으면 제외. 대소문자 무시.
DEFAULT_EXCLUDES = [
    # 인증·비밀키
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config", ".claude", ".codex", ".agents",
    ".env", ".env.*", "*.pem", "*.key", "*.pfx", "*.p12", "*.ppk", "*.jks", "*.keystore", "*.kdbx",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "known_hosts", "authorized_keys",
    "*credential*", "*secret*", "*token*", "*password*", "*passwd*", "*oauth*", "client_secret*",
    "npki", "gpki", "signkorea", "yessign", "인증서*", "*공동인증*", "*공인인증*",
    "*비밀번호*", "*암호*",
    # 금융
    "*금융*", "*은행*", "*증권*", "*계좌*", "*카드명세*", "*급여명세*", "*세금*", "*연말정산*", "*원천징수*",
    "*소득*", "*급여*", "*대출*", "*보험*", "kiwoom*", "*bank*", "*finance*", "tax", "tax_*", "*_tax*", "*-tax*",
    # 건강
    "*건강*", "*의료*", "*병원*", "*진료*", "*처방*", "*검진*", "*health*", "*medical*",
    # 신분증
    "*신분증*", "*주민등록*", "*여권*", "*passport*",
    # 시스템·대량 생성물
    "appdata", "$recycle.bin", "system volume information", "node_modules", ".git", "__pycache__",
    ".venv", "venv", "envs", ".tmp.driveupload", ".cache", "desktop.ini", "thumbs.db", "ntuser.*",
    # 서비스 인증 파일 (2026-12-06 Antigravity 교차검증 I-01 반영)
    ".homewake-*", "*-key", "*_key", "gmail.json", "naver.json", "*service_account*", "*service-account*",
    "*.sqlite", "*.sqlite3",
]

FORBIDDEN_ROOT_PREFIXES = [
    r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData",
    r"C:\$Recycle.Bin", r"C:\System Volume Information", r"C:\Recovery",
]

CATEGORIES = {
    "문서": {"hwp", "hwpx", "doc", "docx", "pdf", "txt", "md", "rtf", "odt", "ppt", "pptx", "xls", "xlsx",
             "csv", "tsv", "hwt", "show", "cell", "key", "pages", "numbers", "epub"},
    "사진": {"jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "heif", "raw", "cr2",
             "nef", "arw", "dng", "svg", "psd", "ai"},
    "영상": {"mp4", "mov", "avi", "mkv", "wmv", "flv", "webm", "m4v", "mts", "m2ts", "3gp"},
    "음성": {"mp3", "wav", "m4a", "aac", "flac", "ogg", "wma", "opus"},
    "개발코드": {"py", "js", "ts", "tsx", "jsx", "java", "c", "cpp", "h", "hpp", "cs", "go", "rs", "rb",
             "php", "sh", "ps1", "bat", "cmd", "html", "css", "scss", "json", "yaml", "yml", "toml",
             "ini", "sql", "ipynb", "r", "kt", "swift", "gs", "xml"},
    "압축": {"zip", "7z", "rar", "tar", "gz", "bz2", "xz", "alz", "egg"},
    "공간정보": {"shp", "dbf", "shx", "prj", "qgz", "qgs", "gpkg", "kml", "kmz", "geojson", "las", "laz"},
}
EXT_TO_CAT = {e: c for c, exts in CATEGORIES.items() for e in exts}


def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def category_of(ext: str) -> str:
    return EXT_TO_CAT.get(ext.lower(), "기타")


# ---------------------------------------------------------------- 설정

def load_config(path: str | None) -> dict:
    cfg = {"exclude": [], "tags": {}, "max_files": DEFAULT_MAX_FILES}
    if path:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        cfg.update({k: v for k, v in user.items() if k in ("exclude", "tags", "max_files", "roots", "presets")})
    return cfg


def excluded(name: str, patterns: list[str]) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, p.lower()) for p in patterns)


def check_root(root: Path, extra_patterns: list[str] | None = None) -> Path:
    """사용자 지정 폴더인지 확인. 위험한 범위면 ValueError."""
    r = Path(os.path.abspath(root))
    patterns = DEFAULT_EXCLUDES + list(extra_patterns or [])
    for part in r.parts[1:]:  # 민감 폴더를 루트로 직접 지정해 제외 규칙을 우회하는 것 차단
        if excluded(part, patterns):
            raise ValueError(f"제외 대상(민감·시스템) 폴더는 스캔하지 않습니다: {r}")
    if not r.is_dir():
        raise ValueError(f"폴더가 아닙니다: {r}")
    if r.parent == r:  # 드라이브 루트
        raise ValueError(f"드라이브 전체 스캔은 금지되어 있습니다: {r}")
    home = Path(os.path.abspath(Path.home()))
    if os.path.normcase(str(r)) == os.path.normcase(str(home)) or os.path.normcase(str(r)) == os.path.normcase(str(home.parent)):
        raise ValueError(f"홈 폴더 전체 스캔은 금지되어 있습니다. 하위 폴더를 지정하세요: {r}")
    rn = os.path.normcase(str(r))
    for p in FORBIDDEN_ROOT_PREFIXES:
        pn = os.path.normcase(p)
        if rn == pn or rn.startswith(pn + os.sep):
            raise ValueError(f"시스템 폴더는 스캔하지 않습니다: {r}")
    if "appdata" in [part.lower() for part in r.parts]:
        raise ValueError(f"AppData 아래는 스캔하지 않습니다: {r}")
    return r


# ---------------------------------------------------------------- DB

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY,
  path TEXT NOT NULL UNIQUE COLLATE NOCASE,
  root TEXT NOT NULL,
  name TEXT NOT NULL,
  ext TEXT NOT NULL,
  size INTEGER NOT NULL,
  ctime REAL, mtime REAL, mtime_ns INTEGER,
  category TEXT NOT NULL,
  cloud_only INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT, hash_size INTEGER, hash_mtime_ns INTEGER, hash_source TEXT,
  first_seen TEXT NOT NULL, updated_at TEXT NOT NULL, last_seen_scan INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_files_size ON files(size);
CREATE INDEX IF NOT EXISTS ix_files_sha ON files(sha256);
CREATE INDEX IF NOT EXISTS ix_files_cat ON files(category);
CREATE INDEX IF NOT EXISTS ix_files_ext ON files(ext);
CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
  name, path, content='files', content_rowid='id', tokenize='trigram');
CREATE TRIGGER IF NOT EXISTS files_ai AFTER INSERT ON files BEGIN
  INSERT INTO files_fts(rowid, name, path) VALUES (new.id, new.name, new.path); END;
CREATE TRIGGER IF NOT EXISTS files_ad AFTER DELETE ON files BEGIN
  INSERT INTO files_fts(files_fts, rowid, name, path) VALUES ('delete', old.id, old.name, old.path); END;
CREATE TRIGGER IF NOT EXISTS files_au AFTER UPDATE OF name, path ON files BEGIN
  INSERT INTO files_fts(files_fts, rowid, name, path) VALUES ('delete', old.id, old.name, old.path);
  INSERT INTO files_fts(rowid, name, path) VALUES (new.id, new.name, new.path); END;
CREATE TABLE IF NOT EXISTS tag_rules(
  tag TEXT NOT NULL, pattern TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'manual',
  PRIMARY KEY(tag, pattern));
CREATE TABLE IF NOT EXISTS tags(
  file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  tag TEXT NOT NULL, PRIMARY KEY(file_id, tag));
CREATE INDEX IF NOT EXISTS ix_tags_tag ON tags(tag);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, root TEXT, started TEXT, finished TEXT,
  added INTEGER DEFAULT 0, updated INTEGER DEFAULT 0, removed INTEGER DEFAULT 0, unchanged INTEGER DEFAULT 0,
  excluded INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, truncated INTEGER DEFAULT 0);
"""


def connect(db: Path) -> sqlite3.Connection:
    db = Path(db)
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    con.execute("INSERT OR IGNORE INTO meta VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
    con.commit()
    return con


def connect_ro(db: Path) -> sqlite3.Connection:
    """읽기 전용 연결(다른 AI·검색 화면용). DB를 절대 수정할 수 없다."""
    uri = Path(db).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    return con


# ---------------------------------------------------------------- 스캔

def _is_cloud(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & CLOUD_MASK)


# Google Drive for desktop의 가상 드라이브(볼륨 레이블 'Google Drive', FAT32)는 온라인 전용 파일도 일반 파일
# 속성(Normal)으로 보인다 → 파일 특성으로 판별할 수 없으므로 그 볼륨의 파일은 모두 '내용 미열람'으로 취급한다.
VIRTUAL_DRIVE_LABELS = {"google drive"}
_volume_cache: dict[str, bool] = {}


def _volume_label(drive_root: str) -> str:
    if os.name != "nt":
        return ""
    import ctypes
    lab = ctypes.create_unicode_buffer(261)
    fs = ctypes.create_unicode_buffer(261)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(ctypes.c_wchar_p(drive_root), lab, 261, None, None, None, fs, 261)
    return lab.value if ok else ""


def on_virtual_drive(path: str | Path) -> bool:
    drive = os.path.splitdrive(str(path))[0].upper()
    if not drive or drive.startswith("\\\\"):
        return False
    if drive not in _volume_cache:
        try:
            _volume_cache[drive] = _volume_label(drive + "\\").strip().lower() in VIRTUAL_DRIVE_LABELS
        except Exception:
            _volume_cache[drive] = False
    return _volume_cache[drive]


def _is_reparse(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT) and not _is_cloud(st)
    except OSError:
        return True


def _walk(root: Path, patterns: list[str], counters: dict, failed_dirs: list[str]):
    stack = [str(root)]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            counters["errors"] += 1
            failed_dirs.append(d)
            continue
        with it:
            for e in it:
                if excluded(e.name, patterns):
                    counters["excluded"] += 1
                    continue
                try:
                    if e.is_dir(follow_symlinks=False):
                        if _is_reparse(e):  # 정션·심볼릭 링크는 따라가지 않음(범위 이탈 방지)
                            counters["excluded"] += 1
                            continue
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        yield e
                except OSError:
                    counters["errors"] += 1


def compile_tag_rules(con: sqlite3.Connection, cfg: dict) -> list[tuple[str, str]]:
    rules = [(t, p) for t, pats in (cfg.get("tags") or {}).items() for p in pats]
    rules += [(r["tag"], r["pattern"]) for r in con.execute("SELECT tag, pattern FROM tag_rules")]
    return rules


def tags_for(path: str, rules: list[tuple[str, str]]) -> set[str]:
    low = path.lower().replace("/", "\\")
    out = set()
    for tag, pat in rules:
        p = pat.lower().replace("/", "\\")
        if any(ch in p for ch in "*?["):
            if fnmatch.fnmatchcase(low, p) or fnmatch.fnmatchcase(os.path.basename(low), p):
                out.add(tag)
        elif p in low:
            out.add(tag)
    return out


def apply_tags(con, file_id: int, path: str, rules) -> None:
    con.execute("DELETE FROM tags WHERE file_id=?", (file_id,))
    for t in tags_for(path, rules):
        con.execute("INSERT OR IGNORE INTO tags VALUES(?,?)", (file_id, t))


def scan(con: sqlite3.Connection, root: Path, cfg: dict, max_files: int | None = None) -> dict:
    root = check_root(root, cfg.get("exclude"))
    patterns = DEFAULT_EXCLUDES + list(cfg.get("exclude") or [])
    max_files = max_files or int(cfg.get("max_files") or DEFAULT_MAX_FILES)
    rules = compile_tag_rules(con, cfg)
    started = now_iso()
    cur = con.execute("INSERT INTO scans(root, started) VALUES(?,?)", (str(root), started))
    scan_id = cur.lastrowid
    c = {"added": 0, "updated": 0, "unchanged": 0, "removed": 0, "excluded": 0, "errors": 0, "truncated": 0}
    failed: list[str] = []
    seen = 0
    virtual = on_virtual_drive(root)
    for e in _walk(root, patterns, c, failed):
        if seen >= max_files:
            c["truncated"] = 1
            break
        seen += 1
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            c["errors"] += 1
            continue
        path = os.path.abspath(e.path)
        name = e.name
        ext = os.path.splitext(name)[1].lstrip(".").lower()
        cloud = 1 if (virtual or _is_cloud(st)) else 0
        ctime = getattr(st, "st_birthtime", st.st_ctime)
        row = con.execute("SELECT id, size, mtime_ns, path FROM files WHERE path=?", (path,)).fetchone()
        ts = now_iso()
        if row is None:
            cur = con.execute(
                "INSERT INTO files(path, root, name, ext, size, ctime, mtime, mtime_ns, category, cloud_only,"
                " first_seen, updated_at, last_seen_scan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (path, str(root), name, ext, st.st_size, ctime, st.st_mtime, st.st_mtime_ns,
                 category_of(ext), cloud, ts, ts, scan_id))
            apply_tags(con, cur.lastrowid, path, rules)
            c["added"] += 1
        elif row["size"] != st.st_size or row["mtime_ns"] != st.st_mtime_ns or row["path"] != path:
            con.execute(
                "UPDATE files SET path=?, name=?, ext=?, size=?, ctime=?, mtime=?, mtime_ns=?, category=?,"
                " cloud_only=?, updated_at=?, last_seen_scan=? WHERE id=?",
                (path, name, ext, st.st_size, ctime, st.st_mtime, st.st_mtime_ns, category_of(ext), cloud,
                 ts, scan_id, row["id"]))
            apply_tags(con, row["id"], path, rules)
            c["updated"] += 1  # 해시는 hash_size/hash_mtime_ns 불일치로 자동 무효화
        else:
            con.execute("UPDATE files SET last_seen_scan=?, cloud_only=? WHERE id=?", (scan_id, cloud, row["id"]))
            c["unchanged"] += 1
        if seen % 2000 == 0:
            con.commit()
    if not c["truncated"]:
        # 이번 스캔에서 보이지 않은 항목 = 삭제·이동·새로 제외된 파일 → 인덱스에서만 제거
        prefix = str(root).rstrip("\\/") + os.sep
        like = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        cands = con.execute(
            "SELECT id, path FROM files WHERE (path LIKE ? ESCAPE '\\' OR path=?) AND last_seen_scan<>?",
            (like, str(root), scan_id)).fetchall()
        failed_n = [os.path.normcase(f).rstrip("\\/") + os.sep for f in failed]
        for r in cands:
            pn = os.path.normcase(r["path"])
            if any(pn.startswith(f) for f in failed_n):  # 읽기 실패 폴더의 항목은 보존
                continue
            con.execute("DELETE FROM files WHERE id=?", (r["id"],))
            c["removed"] += 1
    con.execute(
        "UPDATE scans SET finished=?, added=?, updated=?, removed=?, unchanged=?, excluded=?, errors=?, truncated=?"
        " WHERE id=?", (now_iso(), c["added"], c["updated"], c["removed"], c["unchanged"], c["excluded"],
                       c["errors"], c["truncated"], scan_id))
    con.commit()
    c["scan_id"] = scan_id
    c["root"] = str(root)
    return c


def retag(con, cfg) -> int:
    rules = compile_tag_rules(con, cfg)
    n = 0
    for r in con.execute("SELECT id, path FROM files").fetchall():
        apply_tags(con, r["id"], r["path"], rules)
        n += 1
    con.commit()
    return n


# ---------------------------------------------------------------- 해시·중복

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_candidates(con, all_files: bool = False, min_size: int = 1):
    stale = "(sha256 IS NULL OR hash_size IS NOT size OR hash_mtime_ns IS NOT mtime_ns)"
    if all_files:
        q = f"SELECT id, path, size, mtime_ns FROM files WHERE cloud_only=0 AND size>=? AND {stale}"
        return con.execute(q, (min_size,)).fetchall()
    q = (f"SELECT id, path, size, mtime_ns FROM files WHERE cloud_only=0 AND size>=? AND {stale} AND size IN "
         "(SELECT size FROM files WHERE size>=? GROUP BY size HAVING COUNT(*)>1) ORDER BY size")
    return con.execute(q, (min_size, min_size)).fetchall()


def hash_files(con, all_files=False, min_size=1, max_bytes: int | None = None) -> dict:
    """같은 크기가 2개 이상인 파일만 SHA-256 계산(크기가 유일하면 중복일 수 없음)."""
    res = {"hashed": 0, "bytes": 0, "skipped_cloud": 0, "skipped_changed": 0, "errors": 0, "budget_stop": 0}
    for r in hash_candidates(con, all_files, min_size):
        if max_bytes is not None and res["bytes"] + r["size"] > max_bytes:
            res["budget_stop"] = 1
            break
        try:
            st = os.lstat(r["path"])
            if stat_mod.S_ISLNK(st.st_mode):
                res["errors"] += 1
                continue
        except OSError:
            res["errors"] += 1
            continue
        if _is_cloud(st) or on_virtual_drive(r["path"]):
            con.execute("UPDATE files SET cloud_only=1 WHERE id=?", (r["id"],))
            res["skipped_cloud"] += 1
            continue
        if st.st_size != r["size"] or st.st_mtime_ns != r["mtime_ns"]:
            res["skipped_changed"] += 1  # 다음 scan에서 갱신
            continue
        try:
            digest = sha256_file(r["path"])
        except OSError:
            res["errors"] += 1
            continue
        con.execute("UPDATE files SET sha256=?, hash_size=?, hash_mtime_ns=?, hash_source='computed' WHERE id=?",
                    (digest, r["size"], r["mtime_ns"], r["id"]))
        res["hashed"] += 1
        res["bytes"] += r["size"]
        if res["hashed"] % 200 == 0:
            con.commit()
    con.commit()
    return res


def import_hashes(con, csv_path: str, path_col: str, hash_col: str, size_col: str | None = None) -> dict:
    """기존 정리 결과(예: 사진 정리)의 SHA-256 목록 재사용. 크기가 다르면 버린다."""
    res = {"rows": 0, "matched": 0, "size_mismatch": 0, "not_indexed": 0, "bad_hash": 0}
    with open(csv_path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            res["rows"] += 1
            p, h = (row.get(path_col) or "").strip(), (row.get(hash_col) or "").strip().lower()
            if len(h) != 64 or any(ch not in "0123456789abcdef" for ch in h):
                res["bad_hash"] += 1
                continue
            r = con.execute("SELECT id, size, mtime_ns FROM files WHERE path=?", (os.path.abspath(p),)).fetchone()
            if r is None:
                res["not_indexed"] += 1
                continue
            if size_col and str(row.get(size_col, "")).strip() not in ("", str(r["size"])):
                res["size_mismatch"] += 1
                continue
            con.execute("UPDATE files SET sha256=?, hash_size=size, hash_mtime_ns=mtime_ns, hash_source=? WHERE id=?",
                        (h, "import:" + os.path.basename(csv_path), r["id"]))
            res["matched"] += 1
    con.commit()
    return res


def duplicates(con, min_size: int = 1, limit: int | None = None) -> dict:
    valid = "sha256 IS NOT NULL AND hash_size IS size AND hash_mtime_ns IS mtime_ns"
    groups = con.execute(
        f"SELECT sha256, size, COUNT(*) n FROM files WHERE {valid} AND size>=? GROUP BY sha256 HAVING n>1"
        " ORDER BY size*(n-1) DESC" + (f" LIMIT {int(limit)}" if limit else ""), (min_size,)).fetchall()
    out = []
    for g in groups:
        members = con.execute(f"SELECT path, name, size, mtime FROM files WHERE sha256=? AND {valid} ORDER BY mtime",
                              (g["sha256"],)).fetchall()
        out.append({"sha256": g["sha256"], "size": g["size"], "count": g["n"],
                    "reclaimable": g["size"] * (g["n"] - 1),
                    "files": [{"path": m["path"], "name": m["name"], "mtime": _fmt_time(m["mtime"])} for m in members]})
    unhashed = con.execute(
        "SELECT COUNT(*) FROM files WHERE cloud_only=0 AND (sha256 IS NULL OR hash_size IS NOT size OR hash_mtime_ns IS NOT mtime_ns)"
        " AND size IN (SELECT size FROM files WHERE size>=? GROUP BY size HAVING COUNT(*)>1)", (min_size,)).fetchone()[0]
    return {"groups": out, "group_count": len(out), "reclaimable_total": sum(g["reclaimable"] for g in out),
            "pending_hash": unhashed,
            "note": "보고 전용입니다. 이 도구는 파일을 삭제·이동하지 않습니다. 정리는 사용자가 직접 판단하세요."}


# ---------------------------------------------------------------- 검색·통계 (읽기 전용 API)

def _fmt_time(t):
    return dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else ""


def _parse_date(s: str) -> float:
    return dt.datetime.fromisoformat(s).timestamp()


# ---------------------------------------------------------------- 용도별 프리셋 (논문·기출·원서·개발 문서)

DOC_EXTS = ["pdf", "hwp", "hwpx", "doc", "docx", "ppt", "pptx", "txt", "md"]
PRESETS = {
    "논문": {"ext": ["pdf", "hwp", "hwpx", "doc", "docx"],
           "any": ["논문", "학위", "학술", "학회", "저널", "paper", "journal", "thesis", "보고서", "발굴"]},
    "기출": {"ext": DOC_EXTS + ["jpg", "jpeg", "png"],
           "any": ["기출", "문제", "모의고사", "기말", "중간", "시험", "exam", "오답", "해설"]},
    "원서": {"ext": DOC_EXTS + ["jpg", "jpeg", "png", "zip"],
           "any": ["원서", "지원서", "자기소개서", "자소서", "이력서", "경력기술", "경력증명", "졸업증명", "응시", "제출", "서식", "채용", "취업"]},
    "개발문서": {"ext": ["md", "rst", "txt", "ipynb", "adoc"],
             "any": []},
}


def preset_of(name: str | None, cfg: dict | None = None) -> dict | None:
    if not name:
        return None
    presets = dict(PRESETS, **((cfg or {}).get("presets") or {}))
    if name not in presets:
        raise ValueError(f"프리셋 없음: {name} (사용 가능: {', '.join(presets)})")
    return presets[name]


# ---------------------------------------------------------------- 버전 구분

_VERSION_PATTERNS = [
    (re.compile(r"[\s_\-.]*\((\d{1,3})\)$"), "사본{}"),                     # 파일(1)
    (re.compile(r"[\s_\-]*(?:-\s*)?복사본(?:\s*\((\d+)\))?$"), "복사본{}"),  # 파일 - 복사본, 파일_복사본
    (re.compile(r"[\s_\-]*(?:copy|사본)(\d*)$", re.I), "사본{}"),
    (re.compile(r"[\s_\-]*v(?:er)?\.?\s*(\d+(?:\.\d+)*)$", re.I), "v{}"),     # _v2, ver1.3
    (re.compile(r"[\s_\-]*rev\.?\s*(\d+)$", re.I), "rev{}"),
    (re.compile(r"[\s_\-]*(최종\s*\d*|최종본|final\d*|진짜최종|최최종)$", re.I), "{}"),
    (re.compile(r"[\s_\-]*(수정\s*\d*|수정본|초안|draft\d*|검토본|제출본|출력본)$", re.I), "{}"),
    (re.compile(r"[\s_\-]*((?:19|20)\d{2}[-.]?\d{2}[-.]?\d{2}(?:[_\-]?\d{4,6})?)$"), "{}"),  # 날짜·시각 접미
]


def version_key(name: str) -> tuple[str, str]:
    """파일명에서 버전 표식(_v2, (1), 최종, 수정, 날짜 접미…)을 떼어 (기준 이름, 버전 표식)을 돌려준다."""
    stem = os.path.splitext(name)[0].strip()
    labels = []
    changed = True
    while changed and stem:
        changed = False
        for rx, fmt in _VERSION_PATTERNS:
            m = rx.search(stem)
            if m and m.start() > 0:
                labels.append(fmt.format(*(g or "" for g in m.groups())).strip())
                stem = stem[:m.start()].rstrip(" _-.")
                changed = True
                break
    base = re.sub(r"[\s_\-]+", " ", stem).strip().lower()
    return base, " ".join(reversed(labels))


_STAGE_TOP = re.compile(r"최종|final|제출본|출력본|진짜최종|최최종", re.I)
_STAGE_LOW = re.compile(r"초안|draft", re.I)
_COPY = re.compile(r"사본|복사본|copy", re.I)


def version_order(label: str, mtime: float) -> tuple:
    """버전 묶음 안의 최신 판정 키(클수록 최신). 교차검증 PFI-04: 수정시각만 보면 나중에 복사된 _v1이 _v2를 가린다.
    순서: 최종 표식(최종·final·제출본) → 명시 버전 번호(v·rev) → 날짜 접미 → 초안 아님 → 원본 > 사본 → 수정시각."""
    label = label or ""
    ver = tuple(int(x) for m in re.finditer(r"(?:v|rev)(\d+(?:\.\d+)*)", label, re.I) for x in m.group(1).split("."))
    dm = re.search(r"((?:19|20)\d{2})[-.]?(\d{2})[-.]?(\d{2})(?:[_\-]?(\d{4,6}))?", label)
    date = int("".join(dm.group(i) or "" for i in (1, 2, 3)) + (dm.group(4) or "").ljust(6, "0")) if dm else 0
    final = 1 if _STAGE_TOP.search(label) else 0
    not_draft = 0 if _STAGE_LOW.search(label) else 1
    original = 0 if _COPY.search(label) else 1
    return (final, ver, date, not_draft, original, mtime or 0.0)


def _vgroup_key(name: str) -> tuple[str, str]:
    """교차검증 PFI-03: 확장자가 다른 파일(.hwpx와 .pdf, .csv와 .md)은 다른 묶음."""
    return version_key(name)[0], os.path.splitext(name)[1].lower()


def annotate_versions(con, rows: list[dict]) -> list[dict]:
    """같은 폴더에서 기준 이름이 같은 파일들을 한 버전 묶음으로 보고 최신순 순위를 붙인다(읽기 전용)."""
    cache: dict[str, list[tuple[str, str, float, str]]] = {}
    for r in rows:
        folder = os.path.dirname(r["path"])
        if folder not in cache:
            pre = folder.rstrip("\\/") + os.sep
            esc = pre.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sib = con.execute("SELECT path, name, mtime FROM files WHERE path LIKE ? ESCAPE '\\'"
                              " AND path NOT LIKE ? ESCAPE '\\'",
                              (esc + "%", esc + "%" + os.sep.replace("\\", "\\\\") + "%")).fetchall()  # 하위 폴더 제외
            cache[folder] = [(p, n, m or 0.0, _vgroup_key(n)) for p, n, m in sib]
        base, label = version_key(r["name"])
        gk = _vgroup_key(r["name"])
        group = sorted([s for s in cache[folder] if s[3] == gk],
                       key=lambda s: version_order(version_key(s[1])[1], s[2]), reverse=True)
        r["version_base"] = base
        r["version_label"] = label or "-"
        r["version_count"] = len(group)
        r["version_rank"] = next((i for i, s in enumerate(group, 1) if os.path.normcase(s[0]) == os.path.normcase(r["path"])), 1)
        r["is_latest"] = r["version_rank"] == 1
    return rows


def version_groups(con, root: str | None = None, min_count: int = 2, limit: int = 100) -> list[dict]:
    """버전이 여러 개인 묶음 목록(같은 폴더·같은 기준 이름). 원본은 건드리지 않는다."""
    sql, args = "SELECT path, name, ext, size, mtime FROM files", []
    if root:
        pre = os.path.abspath(root).rstrip("\\/") + os.sep
        sql += " WHERE path LIKE ? ESCAPE '\\'"
        args.append(pre.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    groups: dict[tuple[str, str], list[dict]] = {}
    for p, n, e, s, m in con.execute(sql, args):
        base, label = version_key(n)
        groups.setdefault((os.path.normcase(os.path.dirname(p)), base, os.path.splitext(n)[1].lower()), []).append(
            {"path": p, "name": n, "ext": e, "size": s, "modified": _fmt_time(m), "_m": m or 0, "label": label or "-"})
    out = []
    for (folder, base, _ext), files in groups.items():
        if len(files) < min_count:
            continue
        files.sort(key=lambda f: version_order(f["label"] if f["label"] != "-" else "", f["_m"]), reverse=True)
        for i, f in enumerate(files, 1):
            f["rank"] = i
            del f["_m"]
        out.append({"folder": os.path.dirname(files[0]["path"]), "base": base, "count": len(files),
                    "latest": files[0]["path"], "files": files})
    out.sort(key=lambda g: (-g["count"], g["folder"]))
    return out[:limit]


# ---------------------------------------------------------------- Everything(es.exe) 선택 백엔드

class EverythingUnavailable(RuntimeError):
    pass


def find_es() -> str | None:
    import shutil
    found = shutil.which("es") or shutil.which("es.exe")
    if found:
        return found
    base = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages"
    for p in base.glob("voidtools.Everything.Cli*/es.exe") if base.is_dir() else []:
        return str(p)
    return None


def es_command_line(cmd: list[str]) -> str:
    """es.exe는 명령줄을 직접 해석한다. list2cmdline이 검색어의 큰따옴표를 \\" 로 바꾸면 es가 따옴표를 글자로 찾아
    결과가 0건이 된다(12/7 실측). 옵션 부분만 list2cmdline으로 묶고 es_terms가 만든 "검색어"는 원문 그대로 붙인다.
    따옴표로 감싼 "-export-txt"는 es가 옵션이 아닌 검색 문구로 처리함을 실측으로 확인했다(파일 생성 0)."""
    import subprocess
    is_term = lambda c: len(c) >= 2 and c[0] == c[-1] == '"'
    return " ".join([subprocess.list2cmdline([c for c in cmd if not is_term(c)])] + [c for c in cmd if is_term(c)])


def _run_es(cmd: list[str]) -> tuple[int, bytes, bytes]:
    import subprocess
    arg = es_command_line(cmd) if os.name == "nt" else cmd
    p = subprocess.run(arg, capture_output=True, timeout=20)
    return p.returncode, p.stdout, p.stderr


def es_terms(query: str) -> list[str]:
    """교차검증 PFI-02: 검색어가 es.exe 옵션(-export-txt, /a 등)으로 해석되지 않도록 각 단어를 큰따옴표로 감싸
    Everything 검색 문구로만 넘긴다. 큰따옴표·제어 문자는 제거한다."""
    out = []
    for t in query.split():
        t = re.sub(r'["\x00-\x1f]', "", t).rstrip("\\")  # 끝의 \ 는 닫는 따옴표를 이스케이프할 수 있어 제거
        if t:
            out.append(f'"{t}"')
    return out


def _contained_real_path(p: str, root: Path, real_root: str, patterns: list[str]):
    """교차검증 PFI-01: 표시 경로가 승인 루트 안이라도, 중간 폴더나 파일이 정션·심볼릭 링크면 실제 위치가 밖일 수 있다.
    ① 루트~파일 사이 각 단계의 재분석 지점(클라우드 자리표시자는 제외) ② realpath가 실제 루트 밖 ③ 실제 경로의 민감 이름
    중 하나라도 걸리면 None. 통과하면 (실제 경로, 내용 미열람 여부)."""
    cur = Path(root)
    try:
        for part in Path(p).relative_to(root).parts:
            cur = cur / part
            st = os.lstat(cur)
            attrs = getattr(st, "st_file_attributes", 0)
            if stat_mod.S_ISLNK(st.st_mode) or (attrs & FILE_ATTRIBUTE_REPARSE_POINT and not attrs & CLOUD_MASK):
                return None
        real = os.path.realpath(p)
    except (OSError, ValueError):
        return None
    rn = os.path.normcase(real)
    if not (rn == real_root or rn.startswith(real_root.rstrip("\\/") + os.sep)):
        return None
    try:
        rel = Path(real).relative_to(os.path.realpath(root)).parts
    except ValueError:
        return None
    if any(excluded(x, patterns) for x in rel):
        return None
    return real, bool(on_virtual_drive(real) or _is_cloud(st))


def everything_search(query: str, roots: list[str], cfg: dict | None = None, limit: int = 50,
                      es_path: str | None = None, runner=_run_es) -> list[dict]:
    """Everything 인덱스에서 **승인된 roots 안의 파일만** 이름 검색(읽기 전용).

    Everything은 PC 전체를 색인하지만, 이 함수는 -path 로 범위를 좁히고 결과를 다시
    check_root·제외 규칙으로 걸러 민감 폴더·범위 밖 경로를 버린다. 태그·해시·FTS는 SQLite 백엔드만 지원.
    """
    if not roots:
        raise ValueError("Everything 백엔드도 검색할 폴더(roots)를 지정해야 합니다(PC 전체 검색 금지)")
    es = es_path or find_es()
    if not es:
        raise EverythingUnavailable("es.exe를 찾을 수 없습니다")
    patterns = DEFAULT_EXCLUDES + list((cfg or {}).get("exclude") or [])
    out, seen = [], set()
    for root in roots:
        r = check_root(Path(root), patterns)
        cmd = [es, "-csv", "-n", str(max(1, int(limit)) * 3), "-path", str(r), "/a-d", "-size", "-dm",
               "-size-format", "1", "-date-format", "1", "-sort", "date-modified-descending"] + es_terms(query)
        code, so, se = runner(cmd)
        text_err = se.decode("utf-8", "replace") + so[:200].decode("utf-8", "replace")
        if code != 0 or "IPC not found" in text_err:
            raise EverythingUnavailable("Everything이 실행 중이 아닙니다(IPC 없음)" if "IPC" in text_err
                                        else f"es.exe 실패(code {code})")
        try:
            text = so.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = so.decode("mbcs", "replace") if os.name == "nt" else so.decode("utf-8", "replace")
        rows = list(csv.reader(text.splitlines()))
        if not rows:
            continue
        head = [h.strip().lower() for h in rows[0]]
        ci = lambda *names: next((i for i, h in enumerate(head) if any(n in h for n in names)), None)
        i_path, i_size, i_dm = ci("filename", "full path", "path"), ci("size"), ci("modified")
        if i_path is None:
            raise EverythingUnavailable(f"es.exe 출력 형식을 해석할 수 없습니다: {rows[0][:4]}")
        rn = os.path.normcase(str(r)) + os.sep
        rr = os.path.normcase(os.path.realpath(r))
        for row in rows[1:]:
            if i_path >= len(row):
                continue
            p = os.path.abspath(row[i_path])
            if not os.path.normcase(p).startswith(rn):                     # 범위 밖 차단(표시 경로)
                continue
            rel_parts = Path(p).relative_to(r).parts
            if any(excluded(part, patterns) for part in rel_parts):        # 민감·시스템 이름 차단
                continue
            real = _contained_real_path(p, r, rr, patterns)                # 교차검증 PFI-01
            if real is None:
                continue
            if os.path.normcase(p) in seen:
                continue
            seen.add(os.path.normcase(p))
            size = int(re.sub(r"[^\d]", "", row[i_size]) or 0) if i_size is not None and i_size < len(row) else 0
            mod = row[i_dm].replace("T", " ")[:16] if i_dm is not None and i_dm < len(row) else ""
            name = os.path.basename(p)
            ext = os.path.splitext(name)[1].lstrip(".").lower()
            out.append({"path": p, "name": name, "ext": ext, "size": size, "created": "", "modified": mod,
                        "category": category_of(ext), "cloud_only": real[1], "tags": [], "sha256": None,
                        "backend": "everything"})
    out.sort(key=lambda x: x["modified"], reverse=True)
    return out[:limit]


def search(con, query: str = "", ext: list[str] | None = None, category: str | None = None,
           tag: str | None = None, min_size: int | None = None, max_size: int | None = None,
           after: str | None = None, before: str | None = None, root: str | None = None,
           limit: int = 50, preset: dict | None = None) -> list[dict]:
    where, args, join = [], [], ""
    if preset:
        pexts = [e.lower() for e in preset.get("ext") or []]
        if pexts and not ext:
            where.append("f.ext IN (%s)" % ",".join("?" * len(pexts)))
            args += pexts
        anys = preset.get("any") or []
        if anys:
            where.append("(" + " OR ".join(["f.path LIKE ? ESCAPE '\\'"] * len(anys)) + ")")
            args += ["%" + a.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" for a in anys]
    fts_terms = []
    for term in query.split():
        if len(term) >= 3:  # trigram FTS는 3글자 이상에서 동작
            fts_terms.append('"' + term.replace('"', '""') + '"')
        else:
            where.append("(f.name LIKE ? ESCAPE '\\' OR f.path LIKE ? ESCAPE '\\')")
            t = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            args += [t, t]
    if fts_terms:
        join = "JOIN files_fts ON files_fts.rowid=f.id"
        where.append("files_fts MATCH ?")
        args.append(" AND ".join(fts_terms))
    if ext:
        exts = [e.lower().lstrip(".") for e in ext]
        where.append("f.ext IN (%s)" % ",".join("?" * len(exts)))
        args += exts
    if category:
        where.append("f.category=?"); args.append(category)
    if tag:
        where.append("f.id IN (SELECT file_id FROM tags WHERE tag=?)"); args.append(tag)
    if min_size is not None:
        where.append("f.size>=?"); args.append(min_size)
    if max_size is not None:
        where.append("f.size<=?"); args.append(max_size)
    if after:
        where.append("f.mtime>=?"); args.append(_parse_date(after))
    if before:
        where.append("f.mtime<?"); args.append(_parse_date(before))
    if root:
        where.append("f.path LIKE ? ESCAPE '\\'")
        prefix = os.path.abspath(root).rstrip("\\/") + os.sep  # 'anti'가 'anti-app'에 맞지 않도록 구분자까지
        args.append(prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    sql = (f"SELECT f.id, f.path, f.name, f.ext, f.size, f.ctime, f.mtime, f.category, f.cloud_only, f.sha256,"
           f" (SELECT group_concat(tag, ',') FROM tags WHERE file_id=f.id) tags FROM files f {join}"
           + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY f.mtime DESC LIMIT ?")
    args.append(int(limit))
    rows = [{"path": r["path"], "name": r["name"], "ext": r["ext"], "size": r["size"],
             "created": _fmt_time(r["ctime"]), "modified": _fmt_time(r["mtime"]), "category": r["category"],
             "cloud_only": bool(r["cloud_only"]), "tags": (r["tags"] or "").split(",") if r["tags"] else [],
             "sha256": r["sha256"], "backend": "sqlite"} for r in con.execute(sql, args)]
    return annotate_versions(con, rows)


def stats(con) -> dict:
    tot = con.execute("SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM files").fetchone()
    cats = [dict(r) for r in con.execute(
        "SELECT category, COUNT(*) n, SUM(size) bytes FROM files GROUP BY category ORDER BY bytes DESC")]
    tags = [dict(r) for r in con.execute("SELECT tag, COUNT(*) n FROM tags GROUP BY tag ORDER BY n DESC")]
    roots = [dict(r) for r in con.execute("SELECT root, COUNT(*) n FROM files GROUP BY root")]
    last = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
    hashed = con.execute("SELECT COUNT(*) FROM files WHERE sha256 IS NOT NULL").fetchone()[0]
    cloud = con.execute("SELECT COUNT(*) FROM files WHERE cloud_only=1").fetchone()[0]
    return {"files": tot["n"], "bytes": tot["s"], "hashed": hashed, "cloud_only": cloud,
            "categories": cats, "tags": tags, "roots": roots, "recent_scans": [dict(r) for r in last]}


# ---------------------------------------------------------------- 출력

def human(n: int) -> str:
    f = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or u == "TB":
            return f"{f:.0f}{u}" if u == "B" else f"{f:.1f}{u}"
        f /= 1024
    return str(n)


def csv_safe(v: str) -> str:
    """스프레드시트 수식 인젝션 방지: =,+,-,@ 로 시작하면 작은따옴표를 붙인다."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def _emit_search(rows: list[dict], as_json: bool) -> None:
    if as_json:
        _print_json(rows)
        return
    for r in rows:
        tags = f" [{','.join(r['tags'])}]" if r["tags"] else ""
        cloud = " ☁" if r["cloud_only"] else ""
        ver = ""
        if r.get("version_count", 1) > 1:
            ver = f"  〔버전 {r['version_rank']}/{r['version_count']}{' 최신' if r['is_latest'] else ''} {r['version_label']}〕"
        print(f"{r['modified']}  {human(r['size']):>8}  {r['category']:<4} {r['path']}{tags}{cloud}{ver}")
    print(f"({len(rows)}건)")


def _print_json(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


# ---------------------------------------------------------------- 로컬 검색 화면 (127.0.0.1 전용)

HTML = """<!doctype html><html lang="ko"><meta charset="utf-8"><title>개인 파일 검색</title>
<style>body{font:14px system-ui,'Malgun Gothic',sans-serif;margin:24px;max-width:1100px}
input,select{font:inherit;padding:6px}table{border-collapse:collapse;width:100%;margin-top:12px}
td,th{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}
td.p{font-size:12px;color:#555;word-break:break-all}.n{text-align:right;white-space:nowrap}
.p{font-size:12px;color:#555;word-break:break-all}.tabs button{margin:0 4px 8px 0;padding:6px 12px;border:1px solid #bbb;background:#fff;border-radius:16px}
.tabs button.on{background:#234;color:#fff}.new{background:#dfd;padding:0 4px}.old{background:#eee;color:#777;padding:0 4px}</style>
<h2>개인 파일 검색 <small style="font-weight:normal;color:#777">(읽기 전용 · 이 PC에서만 접속)</small></h2>
<div class=tabs>__PRESETS__</div>
<form id="f"><input type=hidden name="preset" id="preset">
<input name="q" size="36" placeholder="파일명·경로 (예: 한국사 논문)" autofocus>
<select name="category"><option value="">전체 유형</option>__CATS__</select>
<input name="tag" size="8" placeholder="태그"><input name="ext" size="6" placeholder="확장자">
<input name="after" type="date" title="수정일 시작"><label><input type=checkbox name="latest" value="1"> 최신 버전만</label>
<button>검색</button></form><div id="s"></div><table id="t"></table>
<script>
const f=document.getElementById('f'),t=document.getElementById('t'),s=document.getElementById('s'),pr=document.getElementById('preset');
const esc=x=>String(x??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('on'));
b.classList.add('on');pr.value=b.dataset.p;f.requestSubmit();});
f.onsubmit=async e=>{e.preventDefault();const p=new URLSearchParams(new FormData(f));
const r=await fetch('/api/search?'+p);const d=await r.json();if(d.error){s.textContent=d.error;t.innerHTML='';return;}
s.textContent=d.length+'건 (같은 폴더·같은 기준 이름은 버전 묶음으로 표시, 1/3 = 3개 중 최신)';
t.innerHTML='<tr><th>이름</th><th>버전</th><th>유형</th><th class=n>크기</th><th>수정일</th><th>태그</th></tr>'+
d.map(x=>`<tr><td>${esc(x.name)}${x.cloud_only?' ☁':''}<div class=p>${esc(x.path)}</div></td>
<td>${x.version_count>1?`<span class=${x.is_latest?'new':'old'}>${x.version_rank}/${x.version_count}</span> ${esc(x.version_label)}`:'-'}</td>
<td>${esc(x.category)}</td><td class=n>${esc(x.size_h)}</td><td>${esc(x.modified)}</td><td>${esc(x.tags.join(', '))}</td></tr>`).join('');};
</script></html>"""


def api_search(con, q: dict, cfg: dict | None = None) -> list[dict] | dict:
    """웹 화면 /api/search 와 같은 조회(테스트 가능하도록 분리)."""
    try:
        preset = preset_of(q.get("preset") or None, cfg)
    except ValueError as e:
        return {"error": str(e)}
    rows = search(con, q.get("q", ""), ext=[q["ext"]] if q.get("ext") else None,
                  category=q.get("category") or None, tag=q.get("tag") or None,
                  after=q.get("after") or None, limit=200, preset=preset)
    if q.get("latest"):
        rows = [r for r in rows if r["is_latest"]]
    for r in rows:
        r["size_h"] = human(r["size"])
    return rows


def serve(db: Path, port: int, cfg: dict | None = None) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body: bytes, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # DNS 리바인딩 방지: Host 헤더가 로컬일 때만 응답
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                return self._send(403, b"forbidden", "text/plain")
            u = urlparse(self.path)
            if u.path == "/":
                cats = "".join(f"<option>{c}</option>" for c in list(CATEGORIES) + ["기타"])
                names = list(dict(PRESETS, **((cfg or {}).get("presets") or {})))
                tabs = '<button type=button class=on data-p="">전체</button>' + "".join(
                    f'<button type=button data-p="{n}">{n}</button>' for n in names)
                page = HTML.replace("__CATS__", cats).replace("__PRESETS__", tabs)
                return self._send(200, page.encode(), "text/html; charset=utf-8")
            if u.path == "/api/search":
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                con = connect_ro(db)
                try:
                    rows = api_search(con, q, cfg)
                finally:
                    con.close()
                return self._send(200, json.dumps(rows, ensure_ascii=False).encode(), "application/json; charset=utf-8")
            return self._send(404, b"not found", "text/plain")

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)  # 외부 공개 금지: 루프백 고정
    print(f"http://127.0.0.1:{port}/  (Ctrl+C로 종료, 이 PC에서만 접속 가능)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------- CLI

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fileindex", description="개인 파일 검색·중복 탐지 (읽기 전용)")
    ap.add_argument("--db", default=str(DEFAULT_DB), help=f"인덱스 DB 경로 (기본 {DEFAULT_DB})")
    ap.add_argument("--config", help="설정 JSON (제외 패턴·태그 규칙·roots)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="폴더 인덱싱(증분)")
    s.add_argument("roots", nargs="*", help="스캔할 폴더(생략 시 설정의 roots)")
    s.add_argument("--max-files", type=int)
    s.add_argument("--json", action="store_true")

    h = sub.add_parser("hash", help="같은 크기 파일의 SHA-256 계산")
    h.add_argument("--all", action="store_true", help="크기가 유일한 파일도 계산")
    h.add_argument("--min-size", type=int, default=1)
    h.add_argument("--max-gb", type=float, help="이번 실행에서 읽을 최대 용량(GiB = 1024³ 바이트, 5 GiB ≈ 5.37 GB)")
    h.add_argument("--json", action="store_true")

    i = sub.add_parser("import-hashes", help="기존 SHA-256 목록(CSV) 재사용")
    i.add_argument("csv")
    i.add_argument("--path-col", default="path")
    i.add_argument("--hash-col", default="sha256")
    i.add_argument("--size-col")

    d = sub.add_parser("dupes", help="완전 중복 보고")
    d.add_argument("--min-size", type=int, default=1)
    d.add_argument("--limit", type=int)
    d.add_argument("--csv", help="CSV로 저장할 경로")
    d.add_argument("--json", action="store_true")

    q = sub.add_parser("search", help="검색")
    q.add_argument("query", nargs="*")
    q.add_argument("--ext", action="append")
    q.add_argument("--category", choices=list(CATEGORIES) + ["기타"])
    q.add_argument("--tag")
    q.add_argument("--min-size", type=int)
    q.add_argument("--max-size", type=int)
    q.add_argument("--after", help="수정일 시작 (YYYY-MM-DD)")
    q.add_argument("--before", help="수정일 끝 (YYYY-MM-DD, 미포함)")
    q.add_argument("--root")
    q.add_argument("--limit", type=int, default=50)
    q.add_argument("--json", action="store_true")
    q.add_argument("--preset", help="용도별 프리셋: " + ", ".join(PRESETS))
    q.add_argument("--latest", action="store_true", help="버전 묶음에서 최신 파일만")
    q.add_argument("--backend", choices=["sqlite", "everything", "auto"], default="sqlite",
                   help="everything: Everything(es.exe) 이름 검색(설정 roots 안만). auto: 가능하면 everything, 아니면 sqlite")

    vs = sub.add_parser("versions", help="같은 폴더의 버전 묶음 보고(_v2·(1)·최종·날짜 접미 등)")
    vs.add_argument("--root")
    vs.add_argument("--min-count", type=int, default=2)
    vs.add_argument("--limit", type=int, default=50)
    vs.add_argument("--json", action="store_true")

    pc = sub.add_parser("policy-check", help="경로가 스캔 허용 범위인지 확인(읽기 전용, 스캔 안 함)")
    pc.add_argument("paths", nargs="+")

    t = sub.add_parser("tag", help="태그 규칙 추가/삭제/목록")
    t.add_argument("action", choices=["add", "remove", "list"])
    t.add_argument("tag", nargs="?")
    t.add_argument("pattern", nargs="?", help="경로 일부 또는 와일드카드 (예: *논문* 또는 10_논문_한국사)")

    st = sub.add_parser("stats", help="인덱스 요약")
    st.add_argument("--json", action="store_true")

    sv = sub.add_parser("serve", help="로컬 검색 화면 (127.0.0.1 전용)")
    sv.add_argument("--port", type=int, default=8765)

    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    db = Path(a.db)

    if a.cmd == "serve":
        if not db.exists():
            print("인덱스가 없습니다. 먼저 scan을 실행하세요.", file=sys.stderr)
            return 2
        serve(db, a.port, cfg)
        return 0
    if a.cmd == "policy-check":
        bad = 0
        for p in a.paths:
            try:
                print(f"[허용] {check_root(Path(p), cfg.get('exclude'))}")
            except ValueError as e:
                bad += 1
                print(f"[거부] {e}")
        return 1 if bad else 0
    if a.cmd == "search" and a.backend in ("everything", "auto"):
        roots = [a.root] if a.root else (cfg.get("roots") or [])
        try:
            rows = everything_search(" ".join(a.query), roots, cfg, a.limit)
            if a.ext or a.preset:
                pre = preset_of(a.preset, cfg) or {}
                exts = {e.lower().lstrip(".") for e in (a.ext or pre.get("ext") or [])}
                anys = [w.lower() for w in pre.get("any") or []]
                rows = [r for r in rows if (not exts or r["ext"] in exts)
                        and (not anys or any(w in r["path"].lower() for w in anys))]
            _emit_search(rows, a.json)
            return 0
        except (EverythingUnavailable, ValueError) as e:
            if a.backend == "everything":
                print(f"[Everything 사용 불가] {e}", file=sys.stderr)
                return 2
            print(f"[알림] Everything 사용 불가 → SQLite 인덱스로 검색: {e}", file=sys.stderr)
    if a.cmd in ("search", "stats", "dupes", "versions") and not db.exists():
        print("인덱스가 없습니다. 먼저 scan을 실행하세요.", file=sys.stderr)
        return 2
    con = connect_ro(db) if a.cmd in ("search", "stats", "dupes", "versions") else connect(db)
    try:
        if a.cmd == "scan":
            roots = a.roots or cfg.get("roots") or []
            if not roots:
                print("스캔할 폴더를 지정하세요(PC 전체 스캔은 지원하지 않습니다).", file=sys.stderr)
                return 2
            results = []
            for r in roots:
                try:
                    results.append(scan(con, Path(r), cfg, a.max_files))
                except ValueError as e:
                    print(f"[거부] {e}", file=sys.stderr)
                    return 2
            if a.json:
                _print_json(results)
            else:
                for c in results:
                    print(f"{c['root']}: 신규 {c['added']} · 변경 {c['updated']} · 그대로 {c['unchanged']} · "
                          f"인덱스에서 제거 {c['removed']} · 제외 {c['excluded']} · 오류 {c['errors']}"
                          + (" · [상한 도달: 일부만 기록, 삭제 판정 생략]" if c["truncated"] else ""))
        elif a.cmd == "hash":
            r = hash_files(con, a.all, a.min_size, int(a.max_gb * 1024**3) if a.max_gb else None)
            if a.json:
                _print_json(r)
            else:
                print(f"계산 {r['hashed']}개({human(r['bytes'])}) · 클라우드 전용 건너뜀 {r['skipped_cloud']} · "
                      f"변경되어 건너뜀 {r['skipped_changed']} · 오류 {r['errors']}"
                      + (" · 용량 한도 도달(다시 실행하면 이어서 계산)" if r["budget_stop"] else ""))
        elif a.cmd == "import-hashes":
            _print_json(import_hashes(con, a.csv, a.path_col, a.hash_col, a.size_col))
        elif a.cmd == "dupes":
            r = duplicates(con, a.min_size, a.limit)
            if a.csv:
                with open(a.csv, "w", encoding="utf-8-sig", newline="") as f:
                    w = csv.writer(f)
                    w.writerow(["그룹", "sha256", "크기(바이트)", "개수", "절약가능(바이트)", "파일명", "경로", "수정일"])
                    for gi, g in enumerate(r["groups"], 1):
                        for m in g["files"]:
                            w.writerow([gi, g["sha256"], g["size"], g["count"], g["reclaimable"],
                                        csv_safe(m["name"]), csv_safe(m["path"]), m["mtime"]])
            if a.json:
                _print_json(r)
            else:
                for gi, g in enumerate(r["groups"], 1):
                    print(f"[{gi}] {g['count']}개 × {human(g['size'])} → 절약 가능 {human(g['reclaimable'])}")
                    for m in g["files"]:
                        print(f"    {m['mtime']}  {m['path']}")
                print(f"중복 그룹 {r['group_count']}개 · 절약 가능 합계 {human(r['reclaimable_total'])}"
                      + (f" · 아직 해시 안 된 후보 {r['pending_hash']}개(hash 실행 필요)" if r["pending_hash"] else ""))
                print(r["note"])
        elif a.cmd == "search":
            rows = search(con, " ".join(a.query), a.ext, a.category, a.tag, a.min_size, a.max_size,
                          a.after, a.before, a.root, a.limit, preset=preset_of(a.preset, cfg))
            if a.latest:
                rows = [r for r in rows if r["is_latest"]]
            _emit_search(rows, a.json)
        elif a.cmd == "versions":
            gs = version_groups(con, a.root, a.min_count, a.limit)
            if a.json:
                _print_json(gs)
            else:
                for g in gs:
                    print(f"[{g['count']}개] {g['folder']}  · 기준 이름 '{g['base']}'")
                    for f in g["files"]:
                        mark = "최신" if f["rank"] == 1 else f"{f['rank']}번째"
                        print(f"    {mark:<5} {f['modified']}  {human(f['size']):>8}  {f['name']}  ({f['label']})")
                print(f"버전 묶음 {len(gs)}개 (보고 전용, 파일은 건드리지 않음)")
        elif a.cmd == "tag":
            if a.action == "list":
                for r in con.execute("SELECT tag, pattern, source FROM tag_rules ORDER BY tag"):
                    print(f"{r['tag']}\t{r['pattern']}\t({r['source']})")
                for tg, pats in (cfg.get("tags") or {}).items():
                    for p in pats:
                        print(f"{tg}\t{p}\t(config)")
                return 0
            if not a.tag or not a.pattern:
                print("tag add|remove <태그> <패턴>", file=sys.stderr)
                return 2
            if a.action == "add":
                con.execute("INSERT OR IGNORE INTO tag_rules(tag, pattern) VALUES(?,?)", (a.tag, a.pattern))
            else:
                con.execute("DELETE FROM tag_rules WHERE tag=? AND pattern=?", (a.tag, a.pattern))
            con.commit()
            n = retag(con, cfg)
            print(f"태그 규칙 반영: {n}개 파일 재분류")
        elif a.cmd == "stats":
            r = stats(con)
            if a.json:
                _print_json(r)
            else:
                print(f"파일 {r['files']}개 · {human(r['bytes'])} · 해시 {r['hashed']} · 클라우드 전용 {r['cloud_only']}")
                for c in r["categories"]:
                    print(f"  {c['category']:<6} {c['n']:>7}개  {human(c['bytes'])}")
                if r["tags"]:
                    print("태그: " + ", ".join(f"{t['tag']}({t['n']})" for t in r["tags"]))
    finally:
        con.close()
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    sys.exit(main())

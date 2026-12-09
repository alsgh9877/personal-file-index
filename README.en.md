# Personal File Index — local file search & duplicate detection

Indexes file **metadata** (name, path, extension, size, dates) of folders you
choose into a local SQLite database, then searches it and finds byte-identical
duplicates by SHA-256 so you can see how much space duplicates waste.

- **Read-only on your files.** No move/delete/rename features (tests verify
  hashes and mtimes stay unchanged).
- **No network, no installs.** Python 3.12 standard library only.
- Database: `%LOCALAPPDATA%\PersonalFileIndex\index.sqlite3`

## Quick start

```powershell
python fileindex.py scan "C:\Users\<you>\Documents"
python fileindex.py search report 2026
python fileindex.py hash
python fileindex.py dupes --csv duplicates.csv
```

| Command | What it does |
|---|---|
| `scan <folder...>` | Records name/path/ext/size/dates. Later scans are incremental (new/changed/deleted only) |
| `hash` | SHA-256 only for files whose size collides (unique sizes cannot be duplicates). Cached until the file changes. `--max-gb 5` caps one run |
| `import-hashes list.csv --path-col path --hash-col sha256 [--size-col size]` | Reuses an existing hash list; rows with mismatched sizes are dropped |
| `dupes` | Report identical-file groups and reclaimable space (`--csv`, `--json`). Report only |
| `search [terms...]` | Search names/paths with `--category`, `--tag`, `--ext`, `--after`, `--before`, `--min-size`, `--root`, `--json` |
| `tag add <name> "<pattern>"` | Add a user tag rule (path substring or wildcard); applied to future scans too |
| `stats` | Counts/sizes per category, tags, recent scans |
| `serve` | Loopback-only search page at `http://127.0.0.1:8765/` (read-only) |

Copy `config.example.json` to `config.json` to set scan roots, extra exclude
patterns, and tag rules.

## Safety

| Risk | Mitigation |
|---|---|
| Whole-PC scans | Drive roots, your home folder, `C:\Windows`, `Program Files`, `ProgramData`, `AppData` are **rejected**. At most 200,000 files per run (`max_files`); at the cap, deletions are not inferred |
| Sensitive names | Folders/files matching `.ssh`, `.env`, `*.pem`, `*.key`, `*token*`, `*secret*`, certificate/finance patterns, etc. are **not even recorded** (`DEFAULT_EXCLUDES`). Config can only add exclusions, never remove them |
| Cloud placeholder files | Online-only files (Windows `RECALL_ON_DATA_ACCESS`/`OFFLINE`, or a volume labelled `Google Drive`) are recorded as metadata only and never opened or hashed |
| Symlinks | Junctions/symbolic links are not followed; a sensitive folder cannot be used as a scan root |
| Web UI | Bound to `127.0.0.1` with a Host-header check (DNS-rebinding protection) |

Limitations: conservative excludes may skip harmless files. Korean search uses
FTS5 trigram for 3+ characters and LIKE below that. File **contents** are never
searched — names and paths only.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## License

MIT — see `LICENSE`.

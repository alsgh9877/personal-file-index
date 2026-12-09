# Personal File Index — 개인 파일 검색·중복 탐지

사용자가 지정한 Windows 폴더의 **파일 목록(메타데이터)** 을 SQLite에 모아 검색하고,
SHA-256으로 **완전히 같은 파일**을 찾아 절약 가능한 용량을 보고합니다.

- 원본 파일은 **읽기만** 합니다. 삭제·이동·이름 변경 기능은 없습니다(테스트에서 SHA-256·수정시각 무변경 확인).
- 외부 전송 없음. 추가 설치 없음(Python 3.12 표준 라이브러리만 사용).
- 인덱스 DB 기본 위치: `%LOCALAPPDATA%\PersonalFileIndex\index.sqlite3`

## 빠른 시작

```powershell
python fileindex.py scan "C:\Users\<사용자명>\Documents"
```

```powershell
python fileindex.py search 보고서 2026
```

```powershell
python fileindex.py hash
```

```powershell
python fileindex.py dupes --csv 중복보고.csv
```

| 명령 | 하는 일 |
|---|---|
| `scan <폴더…>` | 파일명·경로·확장자·용량·생성일·수정일·유형 기록. 두 번째부터는 **증분**(신규·변경·삭제만 반영) |
| `hash` | **크기가 같은 파일끼리만** SHA-256 계산(크기가 유일하면 중복일 수 없으므로 생략). 한 번 계산한 값은 파일이 바뀌기 전까지 재사용. `--max-gb 5`로 한 번에 읽을 양 제한 |
| `import-hashes 목록.csv --path-col 경로 --hash-col sha256 [--size-col 크기]` | 기존 사진 정리 결과 등의 해시 목록 재사용(크기 불일치 행은 버림) → 재해싱 생략 |
| `dupes` | 완전 중복 그룹·파일명·경로·용량·**절약 가능 공간** 보고(`--csv`, `--json`). 보고 전용 |
| `search [검색어…]` | 파일명·경로 검색. `--category 문서/사진/영상/음성/개발코드/압축/공간정보/기타`, `--tag`, `--ext`, `--after 2026-11-01`, `--before`, `--min-size`, `--root`, `--json` |
| `tag add 논문 "*한국사*"` | 사용자 태그 규칙 추가(경로 일부 또는 와일드카드). 이후 새 파일에도 자동 적용. `tag list`, `tag remove` |
| `stats` | 유형별 개수·용량, 태그, 최근 스캔 기록 |
| `serve` | 로컬 검색 화면 `http://127.0.0.1:8765/` (이 PC에서만 접속, 읽기 전용) |

설정 파일(`--config config.json`)로 스캔 폴더 목록·추가 제외 패턴·태그 규칙을 줄 수 있습니다. `config.example.json` 참고.

## 주요 기능

```powershell
python fileindex.py search --preset 논문 --latest 자기소개서     # 용도별 프리셋 + 최신 버전만
python fileindex.py versions --root "D:\문서"                     # 같은 폴더의 _v2·(1)·최종·수정·날짜 접미 버전 묶음
python fileindex.py search --backend auto 논문                    # Everything이 켜져 있으면 즉시 검색, 아니면 SQLite
python fileindex.py policy-check "C:\Users\me\.ssh" "D:\문서"     # 스캔 허용 범위 확인(스캔하지 않음)
```

- **검색 결과 표시**: 각 결과에 파일 경로·수정일과 버전 정보(예: `버전 1/3 최신 최종`)가 붙습니다.
  - 버전 묶음은 **같은 폴더 안**에서 기준 이름이 같은 파일들입니다. 하위 폴더 파일은 같은 묶음으로 보지 않습니다.
- **웹 화면(`serve`)**:
  - 프리셋 탭, 수정일 시작, "최신 버전만" 체크, 버전 열(최신은 초록, 이전 버전은 회색)이 있습니다.
- **프리셋 추가**: `config.json`에 `"presets": {"문서": {"ext": ["hwpx","pdf"], "any": ["보고서"]}}` 형식으로 넣습니다.
- **Everything 백엔드**: 승인한 `roots`(또는 `--root`) 안에서만 찾습니다. 결과는 같은 민감·범위 규칙으로 다시 거릅니다.
- **실사용 인덱싱 대상**: 사용자가 `config.json`의 `roots`를 승인한 뒤에만 켭니다.

## Google Drive 가상 드라이브 보호

- Drive for desktop은 온라인 전용 파일도 일반 파일 속성으로 보여 줍니다. 그래서 볼륨 레이블(`Google Drive`)로 판별합니다.
- 그 볼륨의 파일은 모두 '내용 미열람'(☁)으로 두고, `hash`도 열지 않습니다.
- 알려진 오탐: 금융 제외 규칙 `*bank*`에 걸려 무해한 폴더(예: 문제 은행 작업 폴더)가 빠질 수 있습니다. 민감 제외 규칙은 설정으로 해제할 수 없게 설계했기 때문에, 필요하면 별도로 결정합니다.
- 관찰: `versions`는 같은 이름에 확장자만 다른 파일도 한 묶음으로 보여 줍니다.

## 안전장치

| 위험 | 막는 방법 |
|---|---|
| PC 전체 무차별 스캔 | 드라이브 루트(`C:\`), 홈 폴더 전체(`C:\Users\<사용자명>`), `C:\Windows`·`Program Files`·`ProgramData`·`AppData`는 **거부**. 폴더를 지정해야만 동작. 한 번에 최대 20만 개(`max_files`) — 상한에 닿으면 삭제 판정을 하지 않음 |
| 민감정보 노출 | `.ssh`·`.env`·`*.pem`·`*.key`·`*token*`·`*secret*`·`인증서`·`NPKI`·`*금융*`·`*은행*`·`*계좌*`·`*세금*`·`*건강*`·`*병원*`·`*신분증*`·`*여권*` 등 이름이 맞는 폴더/파일은 **이름조차 기록하지 않음**(`DEFAULT_EXCLUDES`). 설정의 `exclude`로 추가만 가능(해제 불가) |
| Google Drive 대량 다운로드 | 온라인 전용(클라우드 자리표시자) 파일은 Windows 파일 특성(`RECALL_ON_DATA_ACCESS`·`OFFLINE`)으로 판별해 **내용을 읽지 않고** `☁`로만 표시 |
| 범위 이탈 | 정션·심볼릭 링크는 따라가지 않음. 민감 이름이 들어간 폴더를 루트로 직접 지정해도 거부 |
| 읽기 실패 | 권한 오류로 못 읽은 폴더의 기존 항목은 "삭제됨"으로 처리하지 않음 |
| 외부 접속 | 검색 화면은 `127.0.0.1` 고정 + Host 헤더 검사(DNS 리바인딩 차단) |

한계: 제외 패턴이 보수적이라 `암호학 노트.pdf`처럼 무해한 파일도 빠질 수 있습니다. 한국어 검색은 3글자 이상은 FTS5(trigram), 2글자 이하는 LIKE로 처리합니다. 파일 **내용** 검색은 하지 않습니다(이름·경로만).

## 다른 AI가 쓰는 읽기 전용 인터페이스

GPT·Claude·Codex는 아래 둘 중 하나로 **읽기만** 호출합니다. 둘 다 DB를 `mode=ro`로 열어 수정이 불가능합니다.

1. CLI JSON: `python fileindex.py search 논문 --tag 논문 --json`, `stats --json`, `dupes --json`
2. Python: `import fileindex as fi; con = fi.connect_ro(fi.DEFAULT_DB); fi.search(con, "한국사", category="문서")`

반환 필드: `path, name, ext, size, created, modified, category, cloud_only, tags, sha256`.
향후 MCP 서버로 감쌀 때는 `search`·`stats`·`duplicates` 세 함수만 노출하고 `scan`·`hash`·`tag`는 사용자 수동 실행으로 남깁니다.

## Google Drive

- PC에 동기화된 Drive 폴더(미러링)는 일반 폴더처럼 `scan` 가능. 스트리밍(온라인 전용) 파일은 메타데이터만 기록하고 해시하지 않습니다.
- 클라우드 쪽 메타데이터(Drive 커넥터의 파일명·수정일·용량·md5Checksum)를 가져오는 기능은 **검토만** 했습니다: Drive API의 `md5Checksum`은 SHA-256이 아니라 로컬 해시와 직접 비교할 수 없고, 대량 조회는 커넥터 호출이 많아집니다. 필요해지면 `import-hashes`와 같은 방식의 `import-drive-meta`를 별도 승인 후 추가합니다.

## 테스트

```powershell
python -m unittest discover -s tests -v
```

가상 폴더(논문·취업·사진·개발·민감 폴더)를 임시 디렉터리에 만들어 18개 항목을 검증합니다:
메타데이터·유형 분류, 민감 파일 미기록, 증분(신규·변경·삭제), 새로 제외된 항목 제거, 상한 도달 시 삭제 보류,
위험 루트 거부, 민감 폴더 루트 지정 거부·서비스 키 파일 미기록, `--root` 경계, CSV 수식 이스케이프, **원본 무변경**, 같은 크기만 해시, 변경 시 해시 무효화, 클라우드 전용 미열람, 기존 해시 목록 재사용,
한국어 2·3글자 검색·SQL 특수문자, 필터·태그, 읽기 전용 연결 쓰기 차단, CLI JSON, 검색 화면 루프백·Host 검사.

실제 폴더 시험: 작은 작업 폴더 스캔 → 재스캔 변경 0 → 해시·중복 보고 확인. `C:\`·홈 폴더 스캔 거부 확인.

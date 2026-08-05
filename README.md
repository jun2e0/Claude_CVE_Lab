AI-assisted vulnerability discovery, validation, and CVE research using Claude Code.

> **연구 범위:** 본인 소유의 로컬 Docker 환경에 설치한 공개 배포본만 대상으로 한다.
> 타인이 운영 중인 서비스·스테이징·제3자 인프라는 어떤 경우에도 대상이 아니다.
> 실제 악용 가능한 결함은 **책임있는 공개(Responsible Disclosure)** 절차를 우선한다.

## 어디부터 읽나

| 알고 싶은 것 | 파일 |
|---|---|
| **운영 규칙 · 랩 환경 · 협업 방식** (세션마다 자동 로드) | [CLAUDE.md](CLAUDE.md) |
| **진단 절차** — 5단계 흐름, 정독 체크리스트, 클래스별 판정 기준, 에스컬레이션 | [DIAGNOSIS_PROTOCOL.md](DIAGNOSIS_PROTOCOL.md) |
| **제출 패키지 양식** — 4개 파일 규격 + Patchstack/WPScan/Wordfence 캐노니컬 스코프 원문 | [POC_FORMAT.md](POC_FORMAT.md) |
| **툴킷** — 엔진 구성, 스크립트 사용법, verdict 체계 | [scripts/README.md](scripts/README.md) |
| **랩 스택** — Docker compose, 접속 정보 | [platforms/wordpress/target/README.md](platforms/wordpress/target/README.md) |

**진단을 시작하려면 먼저 설치수 밴드를 정해야 한다** — 기본값이 없고, `pick_targets.py` 가 `--min`/`--max`
없이는 실행을 거부한다. 이유는 CLAUDE.md 맨 앞.

## 구조

```
core/knowledge/        생태계 공용 지식 (techniques · payloads · patches)
platforms/wordpress/   대상 생태계 — target(Docker) · knowledge(결과 KB) · reports(스캔 기록)
scripts/               툴킷 (rt/ 엔진 + CLI) · scripts/tests/ 회귀 테스트 · scripts/rounds/ 라운드 아티팩트
templates/poc/         제출 패키지 빈 골격
poc/                   확정 취약점 패키지 (gitignore — 로컬 전용)
```

`plugins/` · `themes/` · `poc/` · `snapshots/` 는 커밋하지 않는다. 저장소는 **private 유지**.

⚠ `platforms/wordpress/reports/` 의 스캔 리포트는 **지우지 말 것.** `pick_targets.py` 가 그 파일들의
mtime 으로 "우리가 언제 이 플러그인을 봤나"를 판단한다 — `plugins/` 는 gitignore 라 새로 클론하면
리포트가 유일한 기록이고, 지우면 이미 스캔한 대상이 다시 뽑힌다.

## 테스트

```bash
python scripts/tests/run_all.py
```

문서도 테스트한다 — `test_docs.py` 가 밴드 기본값·`--count`·벤더 스코프 원문·문서 간 링크를 검사한다.

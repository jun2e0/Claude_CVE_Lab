# 로컬 전용 셋업 (GitHub 미연결 / Offline)

이 번들은 **GitHub에 연결되지 않은 로컬 전용 사본**이다. `git remote` 가 비어 있어
push/pull 이 불가능하며, Stop 훅(`auto-sync.sh`)은 **로컬 커밋만** 하고 원격을 건드리지 않는다.
협업 저장소(`jun2e0/Claude_CVE_Lab`)와는 완전히 분리돼 있다.

## 전제
- Docker Desktop 설치·실행 중
- Claude Code 설치
- Python 3.9+ (`python`/`pip` PATH 등록)

## 부트스트랩 (순서대로)

```bash
pip install -r requirements.txt
```
```bash
docker compose -f platforms/wordpress/target/docker-compose.yml up -d
```
```bash
WP_ADMIN_PASS=research_admin_pw bash scripts/bootstrap-wp.sh
```
```bash
docker pull semgrep/semgrep
```
- 1번: 외부 의존성은 `requests` 하나뿐(나머진 stdlib).
- 2번: 공개 이미지(mysql/wordpress/wpcli/phpmyadmin/mailhog/nginx)를 자동 pull → 랩 스택 기동.
- 3번: WP 코어 설치. `WP_ADMIN_PASS` 를 명시하지 않으면 랜덤 비번이 잡히니, 문서와 맞추려면 위처럼 넘긴다.
  접속: WP `http://localhost:8080` (`admin` / `research_admin_pw`), phpMyAdmin `:8081`, Mailhog `:8025`.
- 4번(선택): engine2(semgrep 백스톱)용 이미지. 안 받으면 첫 스캔 때 on-demand pull 되고, 못 받으면 engine2만 스킵된다.

## 진단 시작
이 폴더에서 Claude Code 를 열고, 프로토콜대로 **설치수 밴드**를 말하면 진단이 시작된다
(예: "1천~1만 진단해줘", "…vdp모드로", "…mvdp모드로", "…워디펜스 모드로").
`CLAUDE.md` 의 모드/밴드 규칙이 그대로 적용된다.

## 로컬 전용에서 달라지는 점
- **동기화 없음:** 세션이 끝나면 변경사항이 로컬에 자동 커밋만 된다(push 안 함). `git log` 로 이력은 남는다.
- **원격 없음:** `git remote -v` 가 비어 있다. GitHub 로 실수로 나갈 경로가 없다.
- **대상 소스:** `platforms/*/plugins/`·`themes/` 는 비어 있어도 정상 — 스캔 시 wordpress.org 에서 자동 재취득한다.
- **KB:** 누적 지식(findings/failed/sinks/sources)은 번들에 포함돼 있어 이전 학습을 그대로 참조한다.
- **다시 GitHub 에 붙이고 싶으면:** `git remote add origin <URL>` 후 훅을 원래 push 버전으로 되돌린다
  (이 번들의 `.claude/hooks/auto-sync.sh` 는 로컬 커밋 전용으로 교체돼 있다).

## Windows / Git Bash 주의
`CLAUDE.md` 의 "플랫폼 주의사항" 절 참고(MSYS_NO_PATHCONV, docker 명령은 PowerShell, install_target_plugin.sh 대체 절차 등).

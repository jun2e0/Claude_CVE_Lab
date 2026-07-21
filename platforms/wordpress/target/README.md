# Target Environment — WordPress (Docker)

로컬 전용 취약점 연구 환경 (`target/wordpress/`). 외부에 노출하지 않는다 (포트는 `127.0.0.1`에 바인딩되어 있지 않으므로 방화벽/공유 네트워크 환경이면 `docker-compose.yml`의 ports를 `127.0.0.1:8080:80` 형태로 제한할 것을 권장).

> `target/` 아래에 플랫폼별로 대상 환경을 둔다 (`target/wordpress/`, 향후 `target/joomla/` 등). Compose 프로젝트명은 `name: wordpress`로 고정되어 있어 디렉터리를 옮겨도 볼륨(`wordpress_db_data`/`wordpress_wp_data`)과 컨테이너(`rt_wordpress_*`)가 유지된다.

## 구성

| 서비스 | 설명 | 접속 |
|---|---|---|
| wordpress | WP_DEBUG 활성화된 최신 WordPress | http://localhost:8080 |
| db | MySQL 8.0 | 컨테이너 내부 전용 (db:3306) |
| wpcli | WP-CLI (자동화용, 대기 상태로 실행) | `docker compose exec wpcli wp ...` |
| phpmyadmin | DB 조회/조작 | http://localhost:8081 |
| mailhog | 발신 메일 캡처 (비밀번호 재설정 등 테스트) | http://localhost:8025 |

기본 DB 자격증명은 `docker-compose.yml`에 평문으로 있음 (로컬 전용 연구용, 실제 값 아님). 실제 값으로 바꾸지 말 것 — 커밋 시 실제 자격증명이 남는 것을 방지하기 위함.

## 기동

```bash
cd target/wordpress
docker compose up -d
```

DB 헬스체크 통과 후 워드프레스가 뜬다. 최초 1회는 설치 마법사가 필요하므로 아래 부트스트랩 스크립트로 자동 설치한다.

```bash
../scripts/bootstrap-wp.sh
```

완료 후 관리자 로그인: http://localhost:8080/wp-admin (ID/PW는 bootstrap 스크립트 참고).

## Plugin / Theme 마운트

`../plugins`, `../themes` 디렉터리가 각각 `wp-content/plugins-research`, `wp-content/themes-research`로 **읽기 전용** 마운트된다. 실제 활성화용 플러그인/테마는 wp-cli로 워드프레스 관리 아래 디렉터리에 설치하거나, 아래처럼 심볼릭 링크 대신 wp-cli `plugin install` 사용을 권장 (전체 워크플로우는 `CLAUDE.md`의 Workflow 참고).

## 스냅샷 / 복원

테스트 전 반드시 스냅샷을 생성한다.

```bash
../scripts/snapshot.sh <snapshot-name>
../scripts/restore.sh <snapshot-name>
```

## 종료 / 초기화

```bash
docker compose down          # 컨테이너만 정리 (볼륨 유지)
docker compose down -v       # 볼륨까지 완전 초기화 (DB/WP 파일 삭제)
```

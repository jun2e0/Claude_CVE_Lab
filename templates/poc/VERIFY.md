# 직접 확인 가이드 — <플러그인 이름> <한 줄 취약점 요약> (로컬 전용)

<!--
  ⚠ 이 파일은 POC_FORMAT.md §3-1 의 골격이다. 아래 9개 섹션 제목은 고정이다 — 지우거나 순서를 바꾸지 말고
    내용만 채운다. 언어는 **한글**(우리 내부용). <...> 를 전부 실제 값으로 바꾸고 이 주석은 지운다.
  ⚠ 미인증 취약점이면 "방법 A" 의 버튼이 브라우저에서 fetch(..., {credentials:'omit'}) 로 직접 공격한다.
    인증 취약점이면 헬퍼가 서버측 wp_remote_* 로 공격자 로그인 → 익스플로잇을 수행한다.
-->

> ⚠ **로컬 Docker 랩에서만 실행한다. 남의 사이트 대상 실행 금지.**
> <파일을 쓰거나 지우는 등 되돌리기 어려운 실습이면 그 경고를 여기 한 줄 더 적는다.>

## 이게 무슨 취약점인가요? (한 줄)

<비전문가도 아는 말로. 전문용어 없이 "누가 무엇을 할 수 있다".>

> <임팩트가 작으면 여기서 미리 못을 박는다. 부풀리지 않는 것이 이 문서의 기본값이다.>

## 어떻게 증명하나요? (핵심 아이디어)

<무엇을 보면 "터졌다"인지. 한 번의 응답이 아니라 **주체 간 차이**로 판정한다(프로토콜 E-2).>

1. **기준선** — 없는 action 을 세션 없이 → `HTTP 400` `0` (워드프레스 표준 거부)
2. **대조군** — <로그아웃 / 다른 등급> → `<기대값>`
3. **공격** — <최저 권한 주체> + nonce 없음 → `<기대값>`
4. **판정은 응답이 아니라 상태로** — <DB/파일/옵션이 무엇에서 무엇으로 바뀌는지>

> <제3자 API 를 스텁으로 대신 받는다면 여기에 이유와 "스텁이 진짜보다 관대하지 않다"는 근거를 적는다.
>  프로토콜 §I-2: 랩 대역이 진짜보다 관대하면 임팩트가 조작된다. 반증 실험(잘못된 키/토큰 거절)을 버튼으로 둔다.>

## 준비 상태

- WordPress 랩: `http://localhost:8080` (admin / `research_admin_pw`)
- 필요한 플러그인: **<이름> <버전>** (활성) <+ 의존 플러그인>
- 테스트 계정: **<역할>** `<login>` / `<password>` — 헬퍼가 자동 생성 / 또는 **필요 없음(미인증)**
- 전제조건: <벤더 지원 구성(E-1). 이게 없으면 플러그인이 훅을 아예 안 걸어 모든 주체가 `0` 을 받는 함정이 있는지 확인하고, 있으면 여기 명시한다.>

### 재실습 준비

```powershell
docker compose -f platforms/wordpress/target/docker-compose.yml up -d
```

플러그인 설치·활성 (`scripts/install_target_plugin.sh` 는 이 환경에서 안 돕니다 — WSL2 에 docker 연동이 꺼져 있음):

```powershell
docker exec rt_wordpress_wp bash -c "cp -r /var/www/html/wp-content/plugins-research/<slug> /var/www/html/wp-content/plugins/"
docker exec rt_wordpress_wpcli wp plugin activate <slug> --user=1 --allow-root
```

헬퍼(버튼 페이지) 주입 — 열면 시나리오가 **최초 1회만** 자동 시드됩니다:

```powershell
docker cp poc/<폴더명>/helper.php rt_wordpress_wp:/var/www/html/wp-content/mu-plugins/rt_<slug>_verify_helper.php
```

권한이 진짜 낮은지 확인 (PowerShell 이 `$u`·`$_` 를 먹으므로 `wp eval` 대신 이 두 줄):

```powershell
docker exec rt_wordpress_wpcli wp user get <login> --field=roles --allow-root
docker exec rt_wordpress_wpcli wp cap list <role> --allow-root
```

## 방법 A — 버튼 눌러 확인 (제일 쉬움, 추천 ⭐)

1. 관리자로 로그인한 뒤 `http://localhost:8080/?rt_<slug>_verify=1` 접속
2. 상태표에서 <전제조건 충족>과 **🟢 <안전 상태>** 를 확인
3. **① <주체>로 공격 실행** — <서버측 wp_remote_* / 브라우저 fetch credentials:'omit'>, **nonce 필드 0개**
4. **② 결과 확인(새로고침)** — **🔴 <탈취 상태>** 로 바뀌는 것을 봅니다
5. **③ <추가 확인 버튼이 있으면>** — <예: 관리자 화면 열어 팝업 보기 / 스텁 신뢰성 반증>
6. **리셋** — 처음 상태로 되돌립니다

## 방법 B — 명령어로 직접

```bash
python poc/<폴더명>/poc.py --url http://localhost:8080
```

curl 로 직접:

```powershell
docker exec rt_wordpress_wp curl -s -i -X POST "http://localhost/wp-admin/admin-ajax.php" --data "action=<action>"
```

상태 확인:

```powershell
docker exec rt_wordpress_wpcli wp option get <option> --allow-root
```

## 📄 어느 코드에서 터지나요? (취약 지점)

파일: `<path/to/file.php>`

1. **문 여는 곳** — `<file>:<line>`
   ```php
   add_action( 'wp_ajax_<action>', ... );      // nopriv 여부를 반드시 적는다
   ```
2. **유일한 자물쇠** — <없음 / 무엇>
   `check_ajax_referer()` · `wp_verify_nonce()` · `current_user_can()` 중 무엇이 있고 없는지 명시.
   → **같은 릴리스의 형제 핸들러는 검사한다**(`<file>:<line>`) → 설계가 아니라 **누락**이라는 근거.
3. **대상 고르는 곳** — `<$_POST['...']>` <공격자가 무엇을 고를 수 있는지. 못 고르면 그것도 적는다.>
4. **실제 터지는 곳** — `<file>:<line>` `<sink>`

> ℹ️ <안 되는 것도 적는다. 예: "PHP 코드 주입은 안 된다(var_export)" — 부풀리지 않았다는 증거가 된다.>

## 정리 (확인 다 끝난 뒤)

```powershell
docker exec rt_wordpress_wp rm -f /var/www/html/wp-content/mu-plugins/rt_<slug>_verify_helper.php
docker exec rt_wordpress_wpcli wp option delete <시드/결과 옵션들> --allow-root
docker exec rt_wordpress_wpcli wp user delete <login> --yes --allow-root
docker exec rt_wordpress_wpcli wp plugin deactivate <slug> --allow-root
```

> <되돌려야 할 파일이 있으면 그 확인 명령과 기대값(예: `grep -c` 가 `0`)을 여기 적는다.>

## 기대 결과 요약

| 요청 / 확인 | 기대 결과 | 의미 |
|---|---|---|
| 없는 action, 세션 없음 | **HTTP 400 / `0`** | 기준선 🟢 |
| <대조군> | **<값>** | <의미> 🟢(구분 확인) |
| <공격> | **<값>** | 권한 경계 넘음 🔴 |
| <상태 확인 명령> | <before> → **<after>** | 상태로 판정한 실증 🔴 |
| <권한 확인> | <최저권한임> | 진짜 저권한 증명 🔴 |
| <안 되는 것> | **불가** | 부풀리지 않음 🟢 |

## 한 줄 결론

**<한 문장으로 무엇이 가능한지(CWE 포함).>**
<CVSS 와, 보수적으로 보면 얼마인지(바닥값)까지 범위로 적는다.>

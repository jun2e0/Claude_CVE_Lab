# Round Summary — 2026-08-06 (2nd round) band 1k–50k

## 선정

- 밴드: **1,000 ~ 49,999** active installs
- 대상 20개, seed **1532211592**
- `pick_targets.py --count 20 --min 1000 --max 49999 --random --seed 1532211592 --auto`
- 백스톱 전부 ON (semgrep engine2 / dataflow engine1b / axes engine7 / sweep engine8)

## 확정 취약점

**없음 (0건).** 31개 후보 전부 수동 리뷰 후 FP.

## 민감 대상 집중 리뷰 (진입점-only지만 반드시 읽어야 하는 것)

| Plugin | 이유 | 결론 |
|---|---|---|
| **instant-approval-payment-gateway** v1.4.2 | 미인증 REST 결제 콜백 (`permission_callback => __return_true`)이 `payment_complete()` 호출 | **FP** — per-order nonce(`wp_create_nonce('..._'.$order_id)`, HMAC+서버salt)를 직접 문자열 비교로 게이트. nonce는 구매자에게 미노출(server-to-server 콜백, no return URL)·외부 공격자가 계산 불가·paygate.to에만 전송. value_coin 조작도 이 nonce 뒤에 있음. 파일 전체가 방어적 주석으로 가득 = 이미 하드닝됨 |
| **file-upload-for-wpforms** v1.1.1 | 미인증 WPForms AJAX 제출 흐름에 훅해 `$_FILES` 저장 | **FP** — `validate()`가 확장자 allowlist(`$field['supported_files']`, 기본 `jpg\|jpeg\|png\|...` executable 없음)를 `in_array(strict)`로 강제. allowlist는 관리자 폼 설정(공격자 불가). move-queue는 validate 통과분만 이동. 저장경로에 `random_bytes(5)` 40비트 |
| **wp-basic-auth** v1.1.4 | 인증 플러그인 | **FP** — 표준 `wp_authenticate()` 사용. htaccess 조작은 활성화/비활성화 훅(관리자)에서 상수 규칙만 |
| **kliken-ads-pixel-for-meta** v(최신) | NO-GUARD 진입점 2 + REST orders/products (고객 PII) | **FP** — REST orders/products는 `WC_REST_*` 부모 상속(WC REST 인증). misc 라우트 전부 `manage_woocommerce`. nopriv cart 핸들러는 nonce+자기 세션 카트만. init 훅은 textdomain/스케줄 |

## Tier-1 리뷰 결과 (7개)

| Plugin | Version | Surface | 결론 | Notes |
|---|---|---|---|---|
| sliced-invoices | 3.10.0 | 76.25 | FP | 성숙·위생 우수. 관리자 핸들러 create_users/manage_options+nonce+관리자보호. 인보이스 열람은 WP `post_password_required()`. POI 16건은 스칼라 update_post_meta 오분류. CSV 임포트 publish_posts 게이트, XXE는 순수 CSV 오분류 |
| getresponse-official | 1.8.0 | 12.0 | FP | 모든 REST 라우트 `current_user_can('manage_options')`. logger POI는 get_option 스칼라 |
| ultimate-lightbox | 1.1.12 | 7.5 | FP | wp_ajax(인증)+nonce가 manage_options 관리자 화면 스코프. subscriber는 nonce 획득 불가. 옵션 쓰기는 설정/dismissal 타이머 |
| add-to-home-screen-wp | 2.7.5 | 7.0 | FP | 설정 저장 manage_options+check_admin_referer+필드별 sanitize. XSS 1176/1177은 User-Agent 불린을 `'true'/'false'` 리터럴로 출력 |
| wpc-variations-radio-buttons | 3.8.3 | 6.0 | FP | ajax_import/export는 nonce+manage_options 이중 가드. get_plugins/suggestion은 read-only 마케팅 |
| wp-sendgrid-smtp | 1.0.6 | 0.75 | FP | echo의 `$tab`은 하드코딩 배열 키. `$_GET['tab']`은 `==` 비교만, echo 안 됨. manage_options 페이지 |
| zendesk | 1.8.5 | 0.75 | FP | 모든 핸들러 `$agents->_is_agent()` 역할검사+nonce. agent 전용 출력 |

## Entry-point-only 대상 (13개)

sweep 완주 20/20, 진입점 34, **미가드∩민감객체 0**. NO-GUARD 4건(kliken 2=nonce cart+init, instant-approval 2=nonce 결제콜백) 모두 리뷰 후 FP.

themeruby-multi-authors(진입점 4)는 ajax_save_setting 등 nonce+manage_options. infobox/typekit/yandex-metrica/cf7-cep-autofill/wp-missed-schedule-posts/auction-nudge/woo-ajax-add-to-cart/dvk-social-sharing는 진입점 0 또는 프론트 read-only.

## 5-Class Coverage (§H)

| Class | Sweep | 후보 | 확정 | Notes |
|---|---|---|---|---|
| **SQLi** | Yes | 0 | 0 | unprepared 쿼리는 상수 테이블명(FP) |
| **XSS** | Yes | 6 | 0 | 전부 FP (리터럴/스트립/agent·admin 게이트) |
| **File Upload** | Yes | 1(file-upload-for-wpforms) | 0 | 확장자 allowlist 강제(FP) |
| **RCE/POI** | Yes | 20(POI axis) | 0 | 전부 스칼라 update_post_meta 오분류(FP) |
| **SSRF** | Yes | 0 | 0 | 결제 게이트웨이 outbound는 하드코딩 벤더 호스트 |
| **BAC/IDOR** | Yes | 2(authz) | 0 | nonce/역할 게이트(FP) |

## Coverage Reconcile Gate

```
Targets 20 / Candidates 31 / Confirmed 0 / Manual-FP 31 / UNREAD 0
진입점 스윕(§H-7c): 완주 20/20, 진입점 34, NO-GUARD 4, nopriv+논스만 1, 미가드∩민감객체 0
engine7 축(§H): poi 20/20
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=20/20)
```

## KB 변경

- `platforms/wordpress/knowledge/failed/` — 31건 manual FP 이동 (POI 오분류, XSS 리터럴/게이트, CSV 게이트, 결제 nonce 게이트 등)
- 확정 finding 없음 → findings/ 신규 없음

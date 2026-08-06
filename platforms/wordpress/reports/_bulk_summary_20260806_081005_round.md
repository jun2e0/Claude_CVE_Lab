# Round Summary — 2026-08-06 band 1k–50k (seed in bulk log)

## 선정

- 밴드: **1,000 ~ 49,999** active installs
- 대상 20개 (T1 8 + entry-point-only 12, T2 0)
- 자동 선정: `pick_targets.py --count 20 --min 1000 --max 49999 --random --auto`

## 확정 취약점 (1건)

| Plugin | Version | Installs | Type | CWE | CVSS | Auth | Venue |
|---|---|---|---|---|---|---|---|
| **the-pack-addon** | 2.1.6 | 2,000 | Unauth Arbitrary Email Sending | CWE-862 | 6.5 | None | WPScan |

### the-pack-addon ≤ 2.1.6 — Unauthenticated Arbitrary Email Sending

- **핸들러**: `wp_ajax_nopriv_tp_process_form` (`includes/contact_helper.php:39`)
- **결함**: `current_user_can()` 호출 없음. 유일한 가드 `wp_verify_nonce('ajax-nonce')`이나 이 nonce는 `index.php:277`에서 프론트엔드에 공개.
- **수신자 "암호화"**: `encrypt_string()` (L3-15)이 키를 `ord(key)+50`으로 암호문 끝에 내장 → 누구나 역산 가능 (CWE-327).
- **프론트엔드 노출**: `view.php:4`에서 관리자 이메일을 같은 알고리즘으로 암호화해 `data-xld` HTML 속성으로 출력.
- **sink**: `wp_mail($to, $subject, $body, $headers)` (L90), Content-Type: text/html 고정 (L88).
- **동적 검증**: Mailhog로 `attacker@evil.com`에 HTML 이메일 수신 확인. HTTP 200, `{"success":"sent"}`.
- **체이닝**: 프리미티브 3개(관리자 이메일 역산, 이메일 릴레이, 도메인 블랙리스트)가 하나의 공격 흐름에 이미 포함. 권한 상승·코드 실행으로의 별도 escalation 없음.
- **CVE 실사**: Patchstack DB 5건(CSRF, SSRF, LFI, 2x XSS), NVD CVE-2024-11852는 다른 플러그인(bdthemes-element-pack-lite). tp_process_contact_form 관련 기존 CVE 없음 → **probably_new** (search depth).
- **PoC**: `poc/wp_the-pack-addon_2.1.6_unauth-arbitrary-email-sending/` (submit.md, poc.py, VERIFY.md, helper.php)

## 저영향 노트 (확정 미달, 2건)

1. **blog-designer** v3.1.8 — `bd_create_sample_layout` (L608-624): authenticated(wp_ajax only), nonce 없음, cap check 없음. Subscriber+가 `wp_insert_post()` + `update_option()`으로 published 페이지 생성 가능. 임팩트 낮음(콘텐츠 생성, 민감객체 아님).
2. **simple-share-buttons-adder** v8.6.0 — `ssba_ajax_add_creds` (L139): authenticated, nonce 있음, cap check 없음. Subscriber+가 ShareThis property_id/token 덮어쓰기 가능. `esc_url()`가 XSS를 막음. 애널리틱스 조작 수준.

## T1 리뷰 결과 (8개)

| Plugin | Version | Surface | Verdict | Notes |
|---|---|---|---|---|
| bugsnag | 2.0.0 | 60.0 | FP | 모든 핸들러 admin-gated |
| blog-designer | 3.1.8 | 48.75 | Low-impact | bd_create_sample_layout subscriber+ page creation |
| instant-css | 1.2.2 | 45.75 | FP | 모든 핸들러 admin-gated |
| simple-header-footer-html | 1.3.0 | 12.0 | FP | Admin stored XSS (by design) |
| simple-share-buttons-adder | 8.6.0 | 12.0 | Low-impact | Subscriber+ settings change |
| **the-pack-addon** | **2.1.6** | **7.5** | **Confirmed** | **Unauth email sending** |
| robotstxt-rewrite | 1.6.1 | 5.5 | FP | Admin-only with nonce |
| table-for-divi | 1.4.0 | 3.75 | FP | Notification dismiss only |

## Entry-point-only 대상 (12개)

| Plugin | Version | Verdict | Notes |
|---|---|---|---|
| private-google-calendars | — | FP | nopriv AJAX는 설계된 동작(프론트엔드 캘린더), admin_post는 manage_options |
| acf-options-for-polylang | 2.0.0 | Clean | 진입점 없음 |
| bandsintown | 1.4.5 | Clean | 진입점 없음 |
| custom-links-in-elementor-image-carousel | 1.1.1 | Clean | 진입점 없음 |
| html5-cumulus | 1.01 | Clean | 진입점 없음 |
| media-search-enhanced | 1.0.0 | Clean | 진입점 없음 |
| protect-admin-account | 2.1.6 | Clean | 26 FP (보안 플러그인 자체 기능) |
| ricg-responsive-images | 3.1.1 | Clean | 진입점 없음 |
| skp-greeklish-slugs | 1.1.4 | Clean | 진입점 없음 |
| small-phone-button-basic | 1.1.3 | Clean | 진입점 없음 |
| wc-builder | 1.2.1 | Clean | 진입점 없음 |
| wp-term-order | 2.2.0 | Clean | 진입점 없음 |

## 5-Class Coverage (§H)

| Class | Sweep 실행 | 후보 | 확정 | Notes |
|---|---|---|---|---|
| **SQLi** | Yes | 0 | 0 | unprepared queries 4건 모두 상수/테이블명 사용 (FP) |
| **XSS** | Yes | 1 | 0 | the-pack-addon view.php:94 WC filter (FP: DB term, WC 의존) |
| **File Upload** | Yes | 0 | 0 | 업로드 sink 없음 (bugsnag/private-google-calendars는 내부용) |
| **RCE** | Yes | 0 | 0 | bugsnag exec() 6건은 에러 보고, protect-admin은 WP_Filesystem (FP) |
| **SSRF** | Yes | 0 | 0 | outbound 요청 있으나 모두 관리자 전용 또는 하드코딩 URL |
| **BAC/IDOR** | Yes | 1 | 1 | the-pack-addon tp_process_form (Confirmed) |

## Coverage Reconcile Gate

```
Targets 1 / Candidates 4 / Confirmed 1 / Manual-FP 3 / UNREAD 0
진입점 스윕(§H-7c): 완주 1/1, 진입점 16, NO-GUARD 0, nopriv+논스만 5, 미가드∩민감객체 0
engine7 축(§H): none
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=1/1)
```

## KB 변경

- `platforms/wordpress/knowledge/findings/931a98edf27ec1fa.json` — 신규 확정 (the-pack-addon unauth email)
- `platforms/wordpress/knowledge/failed/` — 3건 manual FP 이동 (view.php XSS, manager.php BAC, dash.php SSRF)

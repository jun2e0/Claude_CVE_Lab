# Round Triage — 2026-07-26 bulk (R52)

- Pool: `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 20260726` (표준 풀)
- 대상풀 30/376 (installs 1000-50000, browse=updated, 재현 seed=20260726)
- 파이프라인: engine0/1/1b(dataflow)/2(semgrep Docker)/4(authz) 전수 실행 + T1 전체정독 + T2 흐름슬라이스 + T3 스팟체크 + engine3 라이브 확정

## Round Summary

```
Targets: 30 / T1(전체정독): 5 / T2(슬라이스): 8 / T3(자동+스팟): 17 / Candidates: 90 / Confirmed: 1 / Manual-FP(신규): 6 / precision-suppressed: 33
```

- **T1 정독 플러그인:** sastra-essential-addons-for-elementor v1.0.38, yith-paypal-express-checkout-for-woocommerce v1.60.0, b-timeline v2.0.2, yith-woocommerce-frequently-bought-together v1.59.0, filter-gallery v1.1.3
- **T2 슬라이스 플러그인:** logo-carousel-free, responsive-addons-for-elementor, image-sizes, eu-withdrawal-compliance, simple-revision-control, spectra-blocks, wp-document-revisions, paypal-brasil-para-woocommerce
- **T3(자동만) 17개:** logo/CTA/기타 소형 위주. authz/dataflow 단독히트 없음 (surface=0 다수)
- **VDP-submittable:** 1 (filter-gallery 1.1.3, 아래 §확정건 참조; 단 이전 WPScan 제출과 중복 가능성 있음)
- **CVE due-diligence (F-3-Q 빠른 모드):** filter-gallery 1.1.3 = `probably_new` (NVD 검색 무히트) — 단 F-3-R 정직 기록: 세션 외부 메모리에 동일 결함(v1.1.2 ufg_save_gallery)을 사용자가 Red팀 워크스페이스에서 WPScan에 이미 제출한 이력 존재 → 실제로는 **본인 이전 제출의 미패치/확장 스코프** 가능성 매우 높음. 실제 제출 전 사용자가 WPScan pipeline 상태 확인 필요.

---

## 확정건 (Confirmed) — 1

### 🔴 filter-gallery ≤1.1.3 (최신) — Contributor+ Fail-open Nonce → 임의 post 덮어쓰기 (BAC/IDOR)

- **KB id:** `453d5b982a2d4e53`
- **파일:** `filter-gallery.php:807-866` (`ufg_save_gallery_callback`), 핸들러 등록 line 866
- **패턴:** `if (isset($_POST['nonce']) && !wp_verify_nonce(...)) { fail } else { write }` — nonce **키 자체를 생략**하면 `isset()=false` → 전체 조건 false → else 분기로 진입, `wp_update_post()`가 공격자 제어 ID/제목/본문으로 실행. cap 검사 전무.
- **엔진**: engine4 authz만 처음 잡음(medium) → 수동 T1 정독으로 fail-open 패턴 확정 → engine3 라이브 확정.
- **라이브 PoC (2026-07-26)**:
  ```
  Pre : post 7 owned by admin, title=ADMIN_ORIG, content=admin_original_content
  Bob (Contributor, no edit_others_posts, logged in) →
    POST /wp-admin/admin-ajax.php
      action=ufg_save_gallery
      id=1
      image_id=ufg-attachment-id%5B%5D=7
      image_title=ufg-title%5B7%5D=HACKED_BY_BOB
      image_description=ufg-description%5B7%5D=HACKED_CONTENT_BY_CONTRIBUTOR
      (no nonce param)
  Resp: 200 {"success":true}
  Post: post 7 title=HACKED_BY_BOB, content=HACKED_CONTENT_BY_CONTRIBUTOR
  ```
- **F-2 결함 단위**: 같은 파일 내 sibling 핸들러 4개가 동일 fail-open 패턴 공유 → **1건 리포트로 묶어야 함**:
  - `ufg_gallery_filters_callback` (`filter-gallery.php:533-605`) — 필터 옵션 덮어쓰기 (`update_option ufg_filters_*/ufg_details_*`)
  - `ufg_save_setting_callback` (`filter-gallery.php:985?-1058`) — 설정 옵션 덮어쓰기
  - `ufg_remove_gallery_callback` (`filter-gallery.php:1061-1095`) — **옵션 삭제** (`delete_option ufg_filters_*/ufg_gallery_*/ufg_settings_*/ufg_details_*`, 배열형 do_action=multiple로 여러 갤러리 동시 삭제)
  - `ufg_clone_gallery_callback` (`filter-gallery.php:1099-1161`) — 옵션 복제 (`add_option/update_option`)
  - 대조: 같은 파일 `ufg_li_generate_ajax_callback` (line 608) / `ufg_export_galleries_callback` (line 1171+)는 정확한 `!isset || !verify` + `current_user_can('manage_options')` — 벤더가 안전패턴을 알고 있으나 5개 핸들러에만 안 적용
- **심각도**: Contributor+ (`wp_ajax_`, 로그인 필요) / 임의 post 제목/본문 덮어쓰기 → 관리자 소유 컨텐츠 변조·삭제 옵션 실행 = 실질 CVSS medium (5.4 근사, AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L)
- **⚠ CVE 실사 결과 (F-3-R 정직 기록)**:
  - `cve_check --quick 453d5b982a2d4e53` → `probably_new` (NVD 무히트)
  - **BUT** 세션 외부 KB(Red팀 워크스페이스 memory)에 동일 결함(v1.1.2 ufg_save_gallery)의 WPScan 제출 이력 있음 → 실제 결론은 사용자가 WPScan pipeline에서 그 제출이 어떻게 처리됐는지 확인해야 확정 (published → 제출 안 함 / rejected → 재제출 / in-review → 스코프 확장 코멘트)
  - v1.1.2 → 1.1.3 → 벤더가 패치 안 함 (동일 코드) → 벤더가 아직 통보받지 못함(WPScan 미출판 상태)일 확률 높음
- **제출 판단**: 사용자 확인 필요 (**세션 자동 제출 금지**). 사용자가 원하면 새 제출은 F-2 결함 단위로 5개 sibling 핸들러 전부 포함(스코프 확장). 제출처는 WPScan(CNA, Access Control 카테고리) 권장 (이전 제출과 일관성).

---

## 낙방한 후보 (Manual-FP / 저임팩트) — 요약

| 대상 | 후보 | 판정 | 사유 |
|---|---|---|---|
| sastra-essential-addons-for-elementor 1.0.38 | XSS ajax-handler.php:241 (unauth) | FP | `echo $response` where `$response = gzencode(wp_json_encode($html))`; JSON 인코딩 + Content-Type: application/json + gzip → HTML 파싱 불가 |
| sastra-essential-addons-for-elementor 1.0.38 | XSS ajax-handler.php:744 | FP | 동일 gzip JSON 응답 패턴 |
| yith-paypal-express-checkout-for-woocommerce 1.60.0 | XSS ipn-handler:94 | FP | `print_r($_POST, true)` inside `log_add_message()` — 로그 파일 기록, 응답 아님 |
| yith-paypal-express + yith-frequently-bought-together | plugin-fw/ XSS/LFI | FP | YITH 공용 SDK (plugin-fw) — `system-information-panel.php`는 `manage_options` 관리자 전용 진단페이지 (§F VDP 부적격); gutenberg builder도 관리자 전용. 메모리 [[dedup-yith-plugin-fw-save-toggle]] 참조 |
| b-timeline 2.0.2 | 12× RCE dataflow (`call_user_func`) | FP | 전부 `inc/codestar/classes/` — Codestar Framework 필드 콜백 디스패처(옵션 페이지 렌더링). 사용자 taint 아님, 관리자 옵션 페이지 전용. §G 벤더 SDK FP |
| b-timeline 2.0.2 | `csf-import`/`csf-reset` authz | FP | Codestar Framework 관리자 페이지 AJAX. 렌더링 컨텍스트가 `manage_options` 요구 페이지에서만 nonce 발급 |
| eu-withdrawal-compliance 2.1.0 | unauth admin_post_ ayudawp_euw_confirm | **by-design** | EU 소비자 철회권 공개 신청 폼. 2단계(리뷰→confirm) + honeypot + transient(15min 단일사용) + nonce → CPT 생성. 저장 데이터=신청자 정보. **의도된 공개 접수 창구**로 XSS 가능성만 남고 저장/표시 시 sanitize. 임팩트 미미 |
| responsive-addons-for-elementor 2.2.2 | unauth `rael_mark_template_imported` | 유효하나 저임팩트 | G-2 패턴 확정 (nonce가 `wp_enqueue_scripts` frontend에서 공개 발급). 임의 post에 `_rael_template_imported=1` meta 쓰기 가능. **BUT** 그 meta는 어디서도 읽히지 않고, 짝 transient `rael_template_imported_any`만 admin "리뷰 요청" 알림 노출 트리거 → 실질 임팩트 = 관리자 "리뷰 부탁" 알림 강제 표시. VDP 부적격 수준. 노트만 남김 |
| image-sizes 6.4.1 | SQLI Convert_Webp.php:325 (semgrep-only) | 조사 필요, 저우선순위 | authed-only, semgrep 단독. 시간 관계로 심층검증 미완 |
| simple-revision-control 2.2.5 | Subscriber+ `simple_revision_control_delete_revisions` | 조사 필요, 저우선순위 | nonce action이 사용자 입력 `$posttype` — 특이하나 Subscriber가 해당 action nonce를 획득 가능한지 별도 확인 필요. 시간 관계로 미완 |
| spectra-blocks 1.0.2 | RCE dataflow bsf-analytics:232 | FP | Brainstorm Force analytics SDK, 관리자 옵션 콜백 디스패처 (b-timeline과 동클래스) |
| wp-document-revisions 5.1.3 | XSS trait-file-handler:412 | 저우선순위 | dataflow only, echo 컨텍스트 미확인 |
| paypal-brasil-para-woocommerce 1.7.3 | RCE call_user_func handler:67 | 조사 필요 | PayPal handler 콜백 디스패처 가능성 (SDK 패턴), 미확정 |
| logo-carousel-free 3.6.13 | RCE metabox-options:547 + 2 dismiss BAC | FP+저임팩트 | metabox-options는 sp-framework (ShapedPlugin 벤더 SDK) 콜백; `dismiss_offer_banner`/`never-show-review-notice`는 자기 UI 알림 dismiss (self-scoped 저임팩트) |

## 커버리지 정직 (Honesty)

- T1 정독: 5개 전부 (필요한 부분만 깊이) — 이 중 filter-gallery만 확정 발굴
- T2 슬라이스: 8개 중 4개 심층 확인(eu-withdrawal, responsive-addons, simple-revision, image-sizes/paypal-brasil 요약만) — image-sizes SQLI, simple-revision-control BAC, wp-document-revisions XSS, paypal-brasil-para-woocommerce RCE는 스캔 후보이지만 시간 제약으로 심층 미완 = **shallow**
- T3 17개: 자동 정찰만 (surface=0 대다수). authz/dataflow 단독히트 없음이므로 스팟체크 대상 없었음
- semgrep engine2: ON (Docker 이미지 `semgrep/semgrep:latest` 사용, 정상 실행)
- **개선점**: 시간 재분배 필요 — T2 slice 하위 4개 (image-sizes SQLI, simple-revision BAC, wp-document XSS, paypal-brasil RCE) 는 다음 라운드에서 재검토

## 감사 게이트 (engine6 coverage_reconcile.py) 상태

- **미기록 확정건**: 26건 (이전 라운드 잔여) — 오늘 라운드는 새 확정 1건 추가 (filter-gallery, `probably_new` 기록됨)
- 오늘 라운드 확정건은 게이트 통과 (`probably_new` depth=search 기록 완료)
- 이전 26건은 별도 잔여 작업 (미커밋)

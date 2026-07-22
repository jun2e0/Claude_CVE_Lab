# PoC 패키지 양식 (공유 규약)

확정 취약점을 정리하는 **공용 양식**이다. 협업자 둘 다 이 문서를 따라 **같은 폴더 구조·같은 파일 양식**으로 만든다.

> **중요:** PoC **실물 파일**(작동하는 0-day)은 `poc/`가 `.gitignore`라 **GitHub에 안 올라간다**(로컬 전용). 하지만 **이 양식 문서(`POC_FORMAT.md`)는 공유된다.** 즉 결과물은 각자 로컬에만, 만드는 방식은 공통.

---

## 1. 폴더 구조

확정 취약점 하나당 `poc/` 안에 폴더 하나. 그 안에 **정확히 4개 파일**.

```
poc/
└─ wp_<slug>_<version>_<vulntype>/     # 예: wp_buddypress-media_4.7.11_authenticated-idor-activity-privacy
   ├─ submit.md    # 제출용 리포트 (Patchstack/WPScan)
   ├─ poc.py       # 자동 익스플로잇 스크립트
   ├─ VERIFY.md    # 직접 확인 가이드 (우리 내부용)
   └─ helper.php   # 확인용 버튼 페이지 (mu-plugin)
```

**폴더명 규칙:** `wp_<slug>_<version>_<vulntype>`
- `<slug>` = wordpress.org 플러그인 슬러그 (예: `buddypress-media`)
- `<version>` = 검증한 버전 (예: `4.7.11`)
- `<vulntype>` = 케밥표기 취약점 요약 (예: `unauth-sqli`, `authenticated-idor-activity-privacy`, `account-takeover`)

## 2. 언어 규칙
| 파일 | 언어 | 이유 |
|---|---|---|
| **VERIFY.md** | **한글** | 우리 내부용 |
| **helper.php** (주석/화면) | **한글** | 우리 내부용 |
| **submit.md** | **영문 본문 + 한글(KO) 병기** | Patchstack/WPScan 제출용(영문 표준) |
| **poc.py** (코드/주석) | **영문** | 코드 |

## 3. 각 파일 양식

### 3-1. VERIFY.md — "직접 확인 가이드" (한글, 아래 9단계 고정)
1. `# 직접 확인 가이드 — <이름> (로컬 전용)` + "남의 사이트 금지" 경고 한 줄
2. `## 이게 무슨 취약점인가요? (한 줄)` — 비전문가도 아는 말로
3. `## 어떻게 증명하나요? (핵심 아이디어)` — 무엇을 보면 "터졌다"인지
4. `## 준비 상태` + `### 재실습 준비` — **처음부터 셋업하는 명령** (아래 `## 정리`로 내린 걸 되돌리는 형태). 헬퍼 mu-plugin은 `base64` 또는 `docker cp`로 주입
5. `## 방법 A — 버튼 눌러 확인 (제일 쉬움, 추천 ⭐)` — 헬퍼 버튼 페이지(`?rt_<slug>_verify=1`)로 클릭 실습
6. `## 방법 B — 명령어로 직접` — `poc.py` / `curl`
7. `## 📄 어느 코드에서 터지나요? (취약 지점)` — `파일:줄`과 함께 **문 여는 곳 / 유일한 자물쇠 / 대상 고르는 곳 / 실제 터지는 곳** 번호매김
8. `## 정리 (확인 다 끝난 뒤)` — **제거·원복 명령** (헬퍼 삭제, 테스트 데이터 삭제, 원래 플러그인 재활성)
9. `## 기대 결과 요약` 표 + `## 한 줄 결론`

### 3-2. helper.php — 확인용 버튼 페이지 (mu-plugin, 한글)
- 관리자만 여는 페이지: `?rt_<slug>_verify=1` (열면 시나리오 자동 시드)
- 상태 표시(🟢 안전 / 🔴 탈취됨) + 버튼: **① 공격 실행 / ② 결과 확인(새로고침) / 리셋**
- **비인증** 취약점: 버튼 JS가 브라우저에서 `fetch(..., {credentials:'omit'})`로 직접 공격
- **인증** 취약점: 버튼이 서버측 `wp_remote_*`로 공격자 로그인→세션 nonce→익스플로잇 수행
  - ⚠ 컨테이너 내부 루프백은 **`http://host.docker.internal:8080`** 사용(포트매핑 `8080:80`이라 `localhost:8080`은 컨테이너 안에서 안 닿음)
- 파일명 관례: mu-plugin은 `rt_<slug>_verify_helper.php`

### 3-3. submit.md — 제출 리포트 (영문 + 한글 병기)
- 상단 영문: Title / Summary / Vulnerability details(대상·버전·CWE·인증·전제조건·엔드포인트·**CVSS 3.1 벡터+점수**) / Root cause(코드) / PoC / Impact / Suggested fix / Timeline
- 하단 `# (KO) ...` 동일 내용 한글 요약
- 정직성: 심각도·권한요건·전제조건 부풀리지 않기. 미확정은 "not_confirmed"

### 3-4. poc.py — 자동 익스플로잇 (영문)
- 자체 완결 HTTP 스크립트(로그인→토큰/nonce→공격→성공판정). 상단 docstring에 엔드포인트·CWE·전제조건·"LOCAL LAB ONLY".

## 4. 견본
가장 가까운 **기존 poc 폴더의 파일을 열어 톤·구조를 맞춘다**(예: `poc/wp_mipl-stockist-store-locator_.../`, `poc/wp_projectopia-core_.../`, `poc/wp_buddypress-media_.../`). 그 실물은 로컬에만 있고, 이 문서가 그 형식의 정의다.

## 5. 흐름
확정(engine3 동적 재현 성공) → `poc/wp_<slug>_<ver>_<type>/` 폴더 + 위 4파일 생성 → KB에 confirmed 기록. 외부 제출·책임공개는 **사람이** 수행(Claude는 제출하지 않음).

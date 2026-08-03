# Vulnerability Scan Report — `melhor-envio-cotacao` v2.16.5

- Generated: 2026-08-03 04:21:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19bcbecdff09550f9bbd1fb4628c679b48f1fdb32bcf8408063a476bda7e4f02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Controllers/ShowCalculatorProductPage.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:escutar_solicitacoes_de_frete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'escutar_solicitacoes_de_frete' -> escutar_solicitacoes_de_frete() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `Services/SessionNoticeService.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/Services/SessionNoticeService.php
+++ b/Services/SessionNoticeService.php
@@ -102 +102 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          melhor-envio-cotacao
Version:         2.16.5
Finding:         broken_access_control via unauth-ajax:escutar_solicitacoes_de_frete
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      escutar_solicitacoes_de_frete -> escutar_solicitacoes_de_frete()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

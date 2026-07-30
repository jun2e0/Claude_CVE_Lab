# Vulnerability Scan Report — `wp-yandex-metrika` v1.2.4

- Generated: 2026-07-30 01:12:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `076f6a3dd7159ee7486df4dbf8042b454f24e183ee0e141c9ad14b59a7d18f40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class.ya-metrika-woocommerce.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:yam_get_purchase`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajaxGetPurchase() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `includes/class.ya-metrika-frontend.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/class.ya-metrika-frontend.php
+++ b/includes/class.ya-metrika-frontend.php
@@ -27 +27 @@
+				// FIX: strip CR/LF and sanitize before header( $_COOKIE['_ym_uid'] )
 				setcookie('_ym_uid', $_COOKIE['_ym_uid'], $expires, $path, $domain, $secure);
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/class.ya-metrika-woocommerce.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:yam_get_purchase`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax ajaxGetPurchase() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-yandex-metrika
Version:         1.2.4
Finding:         broken_access_control via unauth-ajax:yam_get_purchase
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      yam_get_purchase -> ajaxGetPurchase()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

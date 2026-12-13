# Vulnerability Scan Report — `contact-form-by-supsystic` v1.13.3

- Generated: 2026-12-13 10:09:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c122e38db979791526d97753e8c503566f414a4d2b37d3b8b95cce942e5b9dcd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/supsystic_promo/mod.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cfs_ces_banner_fold`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxFoldCesBanner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/supsystic_promo/deactivation-v1/deactivation.php:387` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/supsystic_promo/mod.php:567` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `modules/supsystic_promo/deactivation-v1/deactivation.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/supsystic_promo/deactivation-v1/deactivation.php
+++ b/modules/supsystic_promo/deactivation-v1/deactivation.php
@@ -190 +190 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(apply_filters('supsystic_deactivation_endpoint', self::ENDPOINT, $slug), [
```

---

```
======================================
Round Summary

Target:          contact-form-by-supsystic
Version:         1.13.3
Finding:         broken_access_control via authed-ajax:cfs_ces_banner_fold
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_cfs_ces_banner_fold -> ajaxFoldCesBanner()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

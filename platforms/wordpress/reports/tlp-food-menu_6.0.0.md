# Vulnerability Scan Report — `tlp-food-menu` v6.0.0

- Generated: 2026-07-25 01:42:28Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `66d56b8685c424d8d2a288a0224e8a8268cd5a2c9ab478a2b97c0462e52a542a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `app/Helpers/Fns.php:1319` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $html)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Helpers/Fns.php
+++ b/app/Helpers/Fns.php
@@ -1319 +1319 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes_deep( $html ); //phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Reservation/Reservation.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_fmp_resi_meta_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_fmp_resi_meta_status() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Reservation/Reservation.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_fmp_resi_meta_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_fmp_resi_meta_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `app/Controllers/Admin/Ajax/Settings.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Admin/Ajax/Settings.php
+++ b/app/Controllers/Admin/Ajax/Settings.php
@@ -282 +282 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = ! empty( $_GET['include'] ) ? array_map( 'absint', explode( ',', sanitize_text_field( wp_unslash( $_GET['include'] ) ) ) ) : [];
```

---

```
======================================
Round Summary

Target:          tlp-food-menu
Version:         6.0.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      echo stripslashes_deep( $html ); //phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

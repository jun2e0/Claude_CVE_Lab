# Vulnerability Scan Report — `specific-content-for-mobile` v0.5.6

- Generated: 2026-07-28 11:07:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `231b3438f3baf3aba8543f01137439cfab71458db5810e9f0c39059c964b7c9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/scfm-admin.php:905` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eos_scfm_dismiss_offer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax eos_scfm_dismiss_offer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/scfm-admin.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/scfm-admin.php
+++ b/admin/scfm-admin.php
@@ -679 +679 @@
+		// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 		<input id="eos-scfm-save-options" type="submit" name="submit" class="eos-scfm-save-<?php echo esc_attr( $page ); ?> button button-primary submit-vr-opts" value="<?php esc_attr_e( 'Save changes','specific-content-for-mobile' ); ?>"  />
```

### ⚫ XSS — `admin/scfm-admin.php:803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/scfm-admin.php
+++ b/admin/scfm-admin.php
@@ -803 +803 @@
+			// FIX: esc_html( $_REQUEST['scfm-unlink-mobile-version'] )   /* or esc_attr / wp_kses_post depending on context */
 			<p><?php echo wp_kses_post( sprintf( esc_html__( 'Unlinked %s pages.','specific-content-for-mobile' ), sanitize_text_field( $_REQUEST['scfm-unlink-mobile-version'] ) ) ); ?></p>
```

---

```
======================================
Round Summary

Target:          specific-content-for-mobile
Version:         0.5.6
Finding:         broken_access_control via authed-ajax:eos_scfm_dismiss_offer
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_eos_scfm_dismiss_offer -> eos_scfm_dismiss_offer()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

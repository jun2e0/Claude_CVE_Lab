# Vulnerability Scan Report — `persian-woocommerce-shipping` v4.4.5

- Generated: 2026-07-25 09:58:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d926d6eebf0120660d6f7700b3561831298a8a11028b3e3cded5b242fa34197e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-ajax.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -37 +37 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option value='%d' %s>%s</option>", $id, selected( $term_id, $id, false ), $name );
```

### 🟢 XSS — `includes/class-ajax.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -85 +85 @@
+// FIX: esc_html( $city )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option value='%d' %s>%s</option>", $city->term_id, selected( $term_id, $city->term_id, false ), $indent . $city->name );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-install.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pws_install_cities`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax install_cities() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-notice.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pws_update_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          persian-woocommerce-shipping
Version:         4.4.5
Finding:         xss via printf
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      printf( "<option value='%d' %s>%s</option>", $id, selected( $term_id, $id, false
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

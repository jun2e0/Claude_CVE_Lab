# Vulnerability Scan Report — `profit-products-tables-for-woocommerce` v2.1.2

- Generated: 2026-07-26 06:43:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d8a2149a3c38e572c6575b2c832572f724eeee574e5ca41ba9c3a95da2ca5d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `ext/woot-compare/index.php:341` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/ext/woot-compare/index.php
+++ b/ext/woot-compare/index.php
@@ -341 +341 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->get($_REQUEST['table_id'], $_REQUEST['post_type'], false, ['ids' => $ids], $_REQUEST['skin']));
```

### 🟠 XSS — `ext/woot-favourites/index.php:320` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/ext/woot-favourites/index.php
+++ b/ext/woot-favourites/index.php
@@ -320 +320 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die($this->get($_REQUEST['table_html_id'], $_REQUEST['post_type'], $_REQUEST['skin']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/rate_alert.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/woot-attachments/index.php:211` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_update_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/woot-attachments/index.php:212` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_get_attachments_icons_associations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_attachments_icons_associations() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/woot-attachments/index.php:213` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_update_association`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_association() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/woot-compare/index.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_add_to_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax add() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ext/woot-compare/index.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woot_delete_from_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `index.php:1726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1726 +1726 @@
+// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 die('<div class="woot-content-in-popup"><p>' . $res . '</div>');
```

### ⚫ HEADER_INJECTION — `ext/woot-compare/lib/storage.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ext/woot-compare/lib/storage.php
+++ b/ext/woot-compare/lib/storage.php
@@ -61 +61 @@
+                    // FIX: strip CR/LF and sanitize before header( $key )
                     setcookie($key, $value, time() + 1 * 24 * 3600); //1 day
```

### ⚫ HEADER_INJECTION — `ext/woot-favourites/lib/storage.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ext/woot-favourites/lib/storage.php
+++ b/ext/woot-favourites/lib/storage.php
@@ -46 +46 @@
+                    // FIX: strip CR/LF and sanitize before header( $key )
                     setcookie($key, $value, time() + 1 * 24 * 3600); //1 day
```

### ⚫ XSS — `classes/columns.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/columns.php
+++ b/classes/columns.php
@@ -472 +472 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		die(json_encode($this->get_table_columns_data(intval($_REQUEST['post_id']), false)));
```

### ⚫ XSS — `classes/columns.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/columns.php
+++ b/classes/columns.php
@@ -483 +483 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		die(json_encode($this->get_table_columns_data(intval($_REQUEST['post_id']), false)));
```

### ⚫ XSS — `classes/settings.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/settings.php
+++ b/classes/settings.php
@@ -56 +56 @@
+                // FIX: esc_html( $_REQUEST['table_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 die(self::get_table_custom_css(intval($_REQUEST['table_id'])));
```

---

```
======================================
Round Summary

Target:          profit-products-tables-for-woocommerce
Version:         2.1.2
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 6
Root Cause:      die($this->get($_REQUEST['table_id'], $_REQUEST['post_type'], false, ['ids' => $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

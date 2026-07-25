# Vulnerability Scan Report — `product-blocks` v4.4.24

- Generated: 2026-07-25 01:46:09Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `6a07228c7ea7c42069440fbdeaead5928c89d2ac1c1070f30d4498e97f6645a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `addons/product_video/ProductVideo.php:371` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/product_video/ProductVideo.php
+++ b/addons/product_video/ProductVideo.php
@@ -371 +371 @@
+			// FIX: esc_html( $data_value['auto'] )   /* or esc_attr / wp_kses_post depending on context */
 			<p class="form-field  wopb_video_hover_field <?php echo ( $data_value['auto'] == 'yes' || isset( $_POST['wopb_video_autoplay'] ) ? ' wopb-d-none ' . ( isset( $_POST['wopb_video_type'] ) ? $_POST['wopb_video_type'] : ' x ' ) : $type_depend_class ); ?>">
```

### 🟢 XSS — `addons/size_chart/SizeChart.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/size_chart/SizeChart.php
+++ b/addons/size_chart/SizeChart.php
@@ -354 +354 @@
+// FIX: esc_html( $all_product_selected )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wopb-sc-category<?php echo $all_product_selected ? ' wopb-d-none' : ''; ?>">
```

### 🟢 LFI — `addons/size_chart/SizeChart.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/addons/size_chart/SizeChart.php
+++ b/addons/size_chart/SizeChart.php
@@ -384 +384 @@
+// FIX: use an allowlist; validate_file($all_product_selected) and restrict to a known base dir
 'wopb-sc-include-products' . ( $all_product_selected ? ' wopb-d-none' : '' ),
```

### 🟢 XSS — `addons/size_chart/SizeChart.php:833` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/size_chart/SizeChart.php
+++ b/addons/size_chart/SizeChart.php
@@ -833 +833 @@
+// FIX: esc_html( $chart_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wopb-size-chart-image">' . get_the_post_thumbnail( $chart_id ) . '</div>';
```

### 🟢 XSS — `addons/size_chart/SizeChart.php:838` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addons/size_chart/SizeChart.php
+++ b/addons/size_chart/SizeChart.php
@@ -838 +838 @@
+// FIX: esc_html( $table_class )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wopb-sc-table<?php echo $table_class; ?>">
```

### 🟢 LFI — `classes/Dashboard.php:384` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard.php
+++ b/classes/Dashboard.php
@@ -384 +384 @@
+// FIX: use an allowlist; validate_file($post_id) and restrict to a known base dir
 'include'    => get_post_meta( $post_id, 'wopb_sc_category', true ),
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Blocks.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wopb_share_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wopb_share_count_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wopb-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Blocks.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wopb_share_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wopb_share_count_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/compare/Compare.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wopb_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wopb_compare_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wopb-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/compare/Compare.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wopb_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wopb_compare_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/wishlist/Wishlist.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wopb_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wopb_wishlist_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wopb-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/wishlist/Wishlist.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wopb_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wopb_wishlist_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-blocks
Version:         4.4.24
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      <p class="form-field  wopb_video_hover_field <?php echo ( $data_value['auto'] ==
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

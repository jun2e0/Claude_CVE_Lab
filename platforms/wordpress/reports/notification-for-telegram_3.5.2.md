# Vulnerability Scan Report — `notification-for-telegram` v3.5.2

- Generated: 2026-08-30 12:49:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `976f662f0ddb243b76ee7c4995cf9a9184759923d261d0afb41aa0968ae28f6c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `include/nftb_optionpage.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -180 +180 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=<?php echo $_GET['page']; ?>&tab=telegram_settings"
```

### 🟠 XSS — `include/nftb_optionpage.php:181` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -181 +181 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					class="telegram-notify-nav-tab <?php echo $active_tab == 'telegram_settings' ? 'nav-tab-active' : ''; ?>">Telegram
```

### 🟠 XSS — `include/nftb_optionpage.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -183 +183 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=<?php echo $_GET['page']; ?>&tab=post_settings"
```

### 🟠 XSS — `include/nftb_optionpage.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -184 +184 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					class="telegram-notify-nav-tab <?php echo $active_tab == 'post_settings' ? 'nav-tab-active' : ''; ?>">Post /
```

### 🟠 XSS — `include/nftb_optionpage.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -186 +186 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=<?php echo $_GET['page']; ?>&tab=woocommerce"
```

### 🟠 XSS — `include/nftb_optionpage.php:187` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -187 +187 @@
+					// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 					class="telegram-notify-nav-tab <?php echo $active_tab == 'woocommerce' ? 'nav-tab-active' : ''; ?>">Woocomerce</a>
```

### 🟠 XSS — `include/nftb_optionpage.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -189 +189 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="?page=<?php echo $_GET['page']; ?>&tab=surecart"
```

### 🟠 XSS — `include/nftb_optionpage.php:190` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -190 +190 @@
+						// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 						class="telegram-notify-nav-tab <?php echo $active_tab == 'surecart' ? 'nav-tab-active' : ''; ?>">Surecart</a>
```

### 🟠 XSS — `include/nftb_optionpage.php:192` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/nftb_optionpage.php
+++ b/include/nftb_optionpage.php
@@ -192 +192 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<!--     <a href="?page=<?php echo $_GET['page']; ?>&tab=security" class="telegram-notify-nav-tab <?php echo $active_tab == 'security' ? 'nav-tab-active' : ''; ?>">Security</a> -->
```

## Cross-verified false positives

### ⚫ SSRF — `index.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -273 +273 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get("https://api.telegram.org/bot$apiToken/sendMessage?" . http_build_query($data), array('timeout' => 120, 'httpversion' => '1.1'));
```

---

```
======================================
Round Summary

Target:          notification-for-telegram
Version:         3.5.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      <a href="?page=<?php echo $_GET['page']; ?>&tab=telegram_settings"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

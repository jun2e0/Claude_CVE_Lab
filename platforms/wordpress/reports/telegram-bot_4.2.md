# Vulnerability Scan Report — `telegram-bot` v4.2

- Generated: 2026-10-05 22:36:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17c70cd46786558ab49d52fc463df0ae0f0ee1cde5b27a5697d278e346e610e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `panel/send.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/panel/send.php
+++ b/panel/send.php
@@ -46 +46 @@
+            // FIX: esc_html( $telegram_post_ids )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="notice notice-warning" style="margin-bottom:16px;"><p>' . __('Note: You are sending this message to', 'telegram-bot') . ' <b>' . count( $telegram_post_ids ) . ' ' . __('subscribers', 'telegram-bot') . '</b></p></div>';
```

## Cross-verified false positives

### ⚫ LFI — `telegram-bot.php:519` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/telegram-bot.php
+++ b/telegram-bot.php
@@ -519 +519 @@
+    // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
     $json = file_get_contents('php://input');
```

### ⚫ LFI — `parse.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/parse.php
+++ b/parse.php
@@ -2 +2 @@
+	// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 	$json = file_get_contents('php://input');
```

### ⚫ LFI — `telegram-bot.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/telegram-bot.php
+++ b/telegram-bot.php
@@ -173 +173 @@
+            // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
             $json = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          telegram-bot
Version:         4.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo '<div class="notice notice-warning" style="margin-bottom:16px;"><p>' . __('
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

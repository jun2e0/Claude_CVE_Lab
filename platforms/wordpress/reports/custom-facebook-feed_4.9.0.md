# Vulnerability Scan Report — `custom-facebook-feed` v4.9.0

- Generated: 2026-07-24 15:53:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `452298713b1b74adcf83cbf7543e40654efa546c55fb7e718fba0120d40b733b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/Builder/CFF_Source.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CFF_Source.php
+++ b/inc/Builder/CFF_Source.php
@@ -289 +289 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo $data;
```

### 🔵 LFI — `inc/Admin/CFF_Global_Settings.php:492` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CFF_Global_Settings.php
+++ b/inc/Admin/CFF_Global_Settings.php
@@ -492 +492 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents($_FILES["file"]["tmp_name"]);
```

### 🔵 HEADER_INJECTION — `inc/Admin/CFF_Global_Settings.php:550` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/CFF_Global_Settings.php
+++ b/inc/Admin/CFF_Global_Settings.php
@@ -550 +550 @@
+			// FIX: strip CR/LF and sanitize before header( $filename )
 			header('Content-disposition: attachment; filename = "' . $filename . '";');
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CFF_oEmbeds.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_facebook_oembed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax disable_facebook_oembed() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/CFF_oEmbeds.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_instagram_oembed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax disable_instagram_oembed() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/Builder/CFF_Feed_Saver_Manager.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/CFF_Feed_Saver_Manager.php
+++ b/inc/Builder/CFF_Feed_Saver_Manager.php
@@ -317 +317 @@
+			// FIX: esc_html( $_POST['feed_json'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode(CFF_Feed_Saver_Manager::import_feed(stripslashes($_POST['feed_json'])));
```

---

```
======================================
Round Summary

Target:          custom-facebook-feed
Version:         4.9.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo $data;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

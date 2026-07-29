# Vulnerability Scan Report — `formilla-live-chat` v1.4

- Generated: 2026-07-29 00:08:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `356515fc7792b6bc8add34711fabfc62747f419af5fc4e725a3685d766f1a63c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `formilla-live-chat.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/formilla-live-chat.php
+++ b/formilla-live-chat.php
@@ -88 +88 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <div class="metabox-holder" id="formillaLinks" <?php  if(!get_option('FormillaID')){echo 'style="display:none"';} ?> >
```

### 🟣 BROKEN_ACCESS_CONTROL — `formilla-live-chat.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_formilla_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_formilla_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          formilla-live-chat
Version:         1.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div class="metabox-holder" id="formillaLinks" <?php  if(!get_option('FormillaID
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

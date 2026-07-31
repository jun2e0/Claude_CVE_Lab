# Vulnerability Scan Report — `contact-form-7-simple-recaptcha` v0.1.7

- Generated: 2026-07-31 03:03:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27787b1dd0eb5b061e4d462ef44127d608b93f1e22ccc00ef8860ada267d1375`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `contact-form-7-simple-recaptcha.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -156 +156 @@
+// FIX: use an allowlist; validate_file($admin_tab_file) and restrict to a known base dir
 require_once $admin_tab_file;
```

### ⚫ XSS — `contact-form-7-simple-recaptcha.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/contact-form-7-simple-recaptcha.php
+++ b/contact-form-7-simple-recaptcha.php
@@ -147 +147 @@
+                   // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
                    class="nav-tab <?php echo $tab == $tabKey ? 'nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          contact-form-7-simple-recaptcha
Version:         0.1.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

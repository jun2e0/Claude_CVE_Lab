# Vulnerability Scan Report — `download-magnet` v3.0.2

- Generated: 2026-09-18 06:14:47Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd8a301efff704f3c679c935e663cfd55b2d5917af4fa4ce6757592ad144711c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-psdm-downloadmagnet.php:1149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-psdm-downloadmagnet.php
+++ b/includes/class-psdm-downloadmagnet.php
@@ -1149 +1149 @@
+						// FIX: esc_html( $psdm_filter_by_date )   /* or esc_attr / wp_kses_post depending on context */
 						class="psdmtw-space-y-1 psdmtw-w-1/5 <?php echo $psdm_filter_by_date ? '' : 'psdmtw-hidden'; ?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-psdm-downloadmagnet.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:psdm_download_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler psdm_filedownload() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-psdm-downloadmagnet.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:psdm_download_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax psdm_filedownload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-psdm-downloadmagnet.php:1641` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_psdm_uuid, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          download-magnet
Version:         3.0.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      class="psdmtw-space-y-1 psdmtw-w-1/5 <?php echo $psdm_filter_by_date ? '' : 'psd
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

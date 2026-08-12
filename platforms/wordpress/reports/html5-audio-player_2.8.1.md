# Vulnerability Scan Report — `html5-audio-player` v2.8.1

- Generated: 2026-08-12 05:18:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1d55e2bf1e75da9b5515946be8d60dd233235fa9d2ec3ae0d65b8f353664b39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 16 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `inc/Core/Ajax.php:439` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `shortcode/player.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from STORED(2nd-order) in h5ap_player_shortcode_content - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          html5-audio-player
Version:         2.8.1
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      16  FalsePositives(x-verified): 0
Root Cause:      set_transient($cache_key, $prog_url, 30 * DAY_IN_SECONDS);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

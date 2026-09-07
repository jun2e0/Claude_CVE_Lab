# Vulnerability Scan Report — `mihdan-yandex-turbo-feed` v1.6.6

- Generated: 2026-09-07 11:41:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f7796edb4226a9483c153d12dbfc93dc990475532b80168526148c9c8113680f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `templates/feed.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=more_link_text)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mihdan-yandex-turbo-feed
Version:         1.6.6
Finding:         xss via echo
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php echo apply_filters( 'mihdan_yandex_turbo_feed_item_excerpt', $this->get_ex
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

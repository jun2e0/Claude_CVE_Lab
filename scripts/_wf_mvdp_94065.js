export const meta = {
  name: 'mvdp-engine1-fanout',
  description: 'mVDP mode: fan out engine1 manual source review across 10 Patchstack-mVDP targets, each hunting VDP classes',
  phases: [
    { title: 'Engine1 read' },
  ],
}

const WS = 'C:/Users/wnsgm/Desktop/Claude_CVE_Lab'

const SHARED = `You are ENGINE 1 — the actual verdict authority in this project's pipeline. Your job is a STRUCTURED MANUAL SOURCE-CODE REVIEW of one WordPress plugin, hunting real, exploitable vulnerabilities. The automated scanners are only a recon map + backstop; YOU decide what is real by reading the code.

## CRITICAL TOOL RULES
- The plugin source lives under ${WS}/platforms/wordpress/plugins/<slug>/ which is .gitignored. The Grep TOOL respects .gitignore and will return a FALSE "0 matches" for this source. NEVER use the Grep tool on the plugin. ALWAYS use the Bash tool with 'grep -rn' or 'rg --no-ignore -n'. Use ABSOLUTE paths (the Bash cwd persists between calls and drifts).
- Read actual files with the Read tool once grep points you at a location. Read the WHOLE function around each candidate, not just the matched line — impact is often 3 lines below the sink.
- DO NOT write any files. DO NOT run Docker, wp-cli, or any dynamic/exploit test. DO NOT create PoC code. This is READ-ONLY static analysis. Dynamic confirmation happens later in the main loop — you only produce candidates + a dynamic_test_hint for each.

## mVDP VENUE — this target is Patchstack managed-VDP registered
Because this plugin is on the Patchstack mVDP list, classes that STANDARD bug-bounty programs reject are IN SCOPE here. Hunt these aggressively (they are your differentiator), on top of the always-in classes:
- Always-in (highest value, no conditions): SQL Injection, RCE, PHP Object Injection (unserialize of attacker data + a gadget).
- mVDP-opened (normally OUT, IN here): contributor/author-level Stored XSS; IDOR touching orders / attachments / tickets / events / bookings / invoices; SSRF with measurable impact; payment / pricing / order / cart manipulation.
- Also report (WPScan-worthy even if not mVDP): unauth option writes, arbitrary file upload/read/delete, auth bypass, privilege escalation, missing-authorization sensitive writes.

## VDP class checklist (what to confirm while reading)
- SQLi: attacker input concatenated into a query without \\$wpdb->prepare / proper escaping. Confirm the input reaches the query string.
- XSS: stored (echoed later without esc_*) or reflected with JS actually executing. Note the privilege needed to inject and where it renders (site-wide vs admin-only).
- SSRF: user-controlled scheme+host+path into wp_remote_* / curl_* / fsockopen / file_get_contents('http…'). Note whether the RESPONSE BODY is returned (read-SSRF, high impact) vs only an error string (blind). Note the HTTP stack (wp_safe_remote_* blocks internal → Wordfence won't count it as SSRF; raw curl_* is not blocked and bypasses pre_http_request filters).
- RCE / LFI: attacker controls a path/filename reaching include/require/file ops or a callable. Report location ONLY, do not build a PoC.
- Upload: attacker controls BOTH path and extension; executable extension actually writable (blacklist gaps: phar/pht/php7/.htaccess).
- BAC/IDOR: unauthenticated or low-priv path reaching a sensitive sink. B-type (unauth reaches credential option read / secret / password hash / backup file) is top priority. A-type (logged-in gate, low impact) is lower — still note it.
- Object Injection: unserialize()/maybe_unserialize() on attacker-controlled bytes.

## ENTRY POINTS to enumerate (grep for these, then check EACH for auth+nonce+capability guard)
- add_action('wp_ajax_...') and especially add_action('wp_ajax_nopriv_...')
- register_rest_route(... 'permission_callback' => ...)  — a __return_true or missing callback is a red flag
- add_action('admin_post_...') / admin_post_nopriv_
- add_shortcode(...) that reads \\$_GET/\\$_POST/\\$_REQUEST
- init / template_redirect / wp_loaded handlers that read request input
- form handlers, upload handlers, webhook/callback endpoints

## OUTPUT DISCIPLINE
- Fill class_coverage with ONE line per class stating candidate count + how far you read. "candidate 0 (read all N ajax handlers)" is different from "not looked". Be honest.
- For every candidate: real file + line, the exact privilege the attacker needs (read the guard, don't assume), the source→sink flow, whether a nonce/capability guard is present, why it qualifies (and whether mVDP-IN or WPScan-only), a confidence (high/medium/low), and a concrete dynamic_test_hint (what request as which role would confirm it in a local Docker WP).
- Do NOT invent findings. If the plugin is trivial/clean after a thorough read, return an empty candidates list and say so in notes. A confident "clean, here is what I read" is a valid, valuable result.
`

const SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'version', 'summary', 'class_coverage', 'candidates', 'notes'],
  properties: {
    slug: { type: 'string' },
    version: { type: 'string' },
    summary: { type: 'string', description: 'one-paragraph overview of what the plugin does and its overall attack surface' },
    class_coverage: {
      type: 'object',
      additionalProperties: false,
      required: ['ssrf', 'xss', 'sqli', 'rce_lfi', 'upload', 'bac_idor', 'poi', 'other'],
      properties: {
        ssrf: { type: 'string' },
        xss: { type: 'string' },
        sqli: { type: 'string' },
        rce_lfi: { type: 'string' },
        upload: { type: 'string' },
        bac_idor: { type: 'string' },
        poi: { type: 'string' },
        other: { type: 'string', description: 'auth bypass, option write, priv-esc, payment/pricing manip, CSRF, etc.' },
      },
    },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['class', 'title', 'file', 'line', 'entry', 'route', 'sink', 'guard', 'flow', 'why_qualifies', 'confidence', 'dynamic_test_hint'],
        properties: {
          class: { type: 'string', description: 'sqli|xss|ssrf|rce|lfi|poi|upload|bac|idor|csrf|priv_esc|option_write|payment_manip|auth_bypass' },
          title: { type: 'string' },
          file: { type: 'string', description: 'path relative to plugin dir' },
          line: { type: 'integer' },
          entry: { type: 'string', description: 'unauth|subscriber|contributor|author|editor|admin' },
          route: { type: 'string', description: 'ajax action / rest route / shortcode / admin_post / handler name' },
          sink: { type: 'string' },
          guard: { type: 'string', description: 'nonce/capability check present? quote it, or "none"' },
          flow: { type: 'string', description: 'source -> ... -> sink' },
          why_qualifies: { type: 'string', description: 'why exploitable + mVDP-IN or WPScan-only' },
          confidence: { type: 'string', description: 'high|medium|low' },
          dynamic_test_hint: { type: 'string' },
        },
      },
    },
    notes: { type: 'string' },
  },
}

const TARGETS = [
  { slug: 'shared-files', version: '1.7.70', effort: 'high',
    signal: 'engine7 axes: poi=11, upload=1. surface 47.75 (HIGHEST this round). 243 php files / 77k loc. Focus the 11 POI-starred rows (unserialize on attacker data) and any file up/download/delete handlers — this is a file-sharing plugin so upload/download/IDOR on attachments (mVDP-IN) is the core surface.' },
  { slug: 'login-with-phone-number', version: '1.8.72', effort: 'high',
    signal: 'engine4 authz=15, engine7 axes authbypass=8 / nonce=8 / xss=2, engine8 sweep=26 entry points, 7 NO-GUARD, 2 unguarded+sensitive. sweep_review CRASHED so no report — read the 26 entry points yourself. This is a LOGIN/AUTH plugin: hunt authentication bypass (OTP/phone-login logic), account takeover, unauth privilege escalation. Strongest signal this round.' },
  { slug: 'connector-civicrm-mcrestface', version: '1.0.12', effort: 'high',
    signal: 'engine7 axes sqli=2, surface 9.25 (vdp_accepted=1). A REST connector to CiviCRM — check register_rest_route permission_callbacks and the 2 SQLi-starred rows. Unauth REST reaching a raw query is the prize.' },
  { slug: 'premmerce-woocommerce-wholesale-pricing', version: '1.1.13', effort: 'high',
    signal: 'engine2 semgrep=30 (26 vendor-suppressed), engine8 sweep=5 entry / 1 NO-GUARD. WooCommerce wholesale PRICING plugin — payment/pricing/cart manipulation and order tampering are mVDP-IN. Look for AJAX that sets prices/roles/discounts without capability checks, and IDOR on wholesale customer records.' },
  { slug: 'contact-forms', version: '2.3.5', effort: 'high',
    signal: 'engine1=41 candidates, engine7 axes nonce=1 / upload=1, engine8 sweep=24 entry / 1 unguarded+sensitive. sweep_review CRASHED. Contact form plugin — hunt unauth form submission handlers reaching SQLi/stored-XSS/file-upload, and the 1 unguarded+sensitive sweep hit. 100 php / 30k loc.' },
  { slug: 'webberzone-link-warnings', version: '1.5.1', effort: 'high',
    signal: 'engine1b dataflow=1, triage vdp_high=1, engine8 sweep=2 entry points. 27 php / 9k loc. Read the dataflow-flagged path fully; check settings/save handlers and any link-processing that fetches URLs (SSRF).' },
  { slug: 'reoon-email-verifier', version: '2.1.2', effort: 'medium',
    signal: 'engine8 sweep=3 entry points, else quiet. Email verifier — it calls an external API and processes emails/domains; look for SSRF (user-controlled host into wp_remote_*/curl), API-key option exposure via unauth endpoints, and CSV/list upload handling. 29 php / 3.1k loc.' },
  { slug: 'custom-post-type-parents', version: '1.1.3', effort: 'medium',
    signal: 'surface 0.0, quiet. 2 php / 680 loc. Small — read it fully. Check any save/meta handler and shortcode/query that takes request input (SQLi via unsanitized post/meta query).' },
  { slug: 'wp-flipclock', version: '1.10.1', effort: 'low',
    signal: 'surface 0.0. 4 php / 193 loc. Tiny — read all of it. Check shortcode attributes echoed unescaped (reflected/stored XSS) and any admin save handler.' },
  { slug: 'newest-replies-first-in-bbpress', version: '1.0.4', effort: 'low',
    signal: 'surface 0.0. 1 php / 15 loc. Trivial — read the whole file and confirm clean or flag anything.' },
]

phase('Engine1 read')

const results = await parallel(TARGETS.map(t => () =>
  agent(
    `${SHARED}\n\n## YOUR TARGET\nslug: ${t.slug}\nversion: ${t.version}\nsource dir (ABSOLUTE): ${WS}/platforms/wordpress/plugins/${t.slug}/\n\n## AUTOMATED RECON SIGNAL (a map, not a verdict)\n${t.signal}\n\nRead the source now. Enumerate entry points with Bash grep, read each guarded/unguarded handler, trace source->sink, and return your structured findings. Remember: use Bash grep (never the Grep tool) and absolute paths; write nothing; run no dynamic tests.`,
    { label: `e1:${t.slug}`, phase: 'Engine1 read', schema: SCHEMA, effort: t.effort, agentType: 'general-purpose' }
  )
))

return { results: results.filter(Boolean) }

export const meta = {
  name: 'mvdp-deepread-7682796',
  description: 'mVDP round: deep manual source read of 8 source-bearing targets, VDP-class targeted',
  phases: [
    { title: 'DeepRead' },
  ],
}

const REPO = 'C:/Users/wnsgm/Desktop/Claude_CVE_Lab'

const SHARED = `
You are engine-1 (manual code review) for a WordPress vulnerability-research lab. Your job is a
STRUCTURED, ADVERSARIAL source read of ONE target. You are the real verdict authority; the automated
engines only tell you where to look. Be honest and precise — no inflation.

## HARD RULES
- The plugin/theme source lives in a **.gitignored** directory, so the Grep *tool* returns FALSE "0 matches".
  You MUST search with **Bash \`grep -rn\`** (or \`rg --no-ignore\`). Use the **Read tool** to read specific files
  (Read works on gitignored paths). ALWAYS use ABSOLUTE paths under ${REPO}.
- DO NOT write any PoC/exploit files, do not modify anything, do not run Docker. Read-only analysis only.
  (Dynamic confirmation happens later in the main loop.) Report file:line and the traced reasoning.
- Trace guards TRANSITIVELY: follow the plugin's own wrapper functions (e.g. a custom capability check,
  a nonce-verify helper) to their definition before concluding "guarded" or "unguarded".

## VDP-CLASS TARGETING (weight, not a filter — report everything you find, but prioritize these)
Confirm, during the read, what makes a finding actually qualify:
- **SQLi / RCE / PHP Object Injection (unserialize)** — top tier, NO extra condition. For unserialize, judge
  whether attacker controls the string AND whether a gadget chain is plausible (be honest if none).
- **LFI/RFI, file upload/delete/download** — attacker must control BOTH path AND extension; a forced \`.php\`
  suffix or server-side extension whitelist DISqualifies it (still note as WPScan-tier).
- **SSRF** — FIRST check the HTTP stack: \`wp_safe_remote_*\`/\`wp_http_validate_url()\` => Wordfence won't treat
  as SSRF. Raw \`curl_*\`/\`fsockopen\`/\`file_get_contents('http...')\` bypass WP filters. SSRF qualifies only if
  response BODY returns to the attacker or full-site-compromise; a third-party key leak / port oracle is weaker.
- **BAC (B-type = the target)**: unauthenticated / low-priv path reaching a SENSITIVE sink — reading
  credential-type options (\`get_option('..._api_key'|'..._secret'|password/hash')\`) INTO the response,
  backup/SQL files, order/ticket/booking/attachment IDOR. A boolean "has_api_key" or internal-only use does
  NOT qualify — the value must reach output. (A-type = login-gated low-impact = downgrade, not the target.)
- **XSS** — site-wide STORED, or reflected where JS actually executes AND no nonce gates it. A nonce on a
  reflected path removes bounty eligibility (note it, don't inflate).
- **Privilege escalation** must reach Contributor+ (Subscriber is not enough). **Settings change** must be a
  meaningful WP option (users_can_register/default_role type), not an internal flag.

## COMMON FALSE-POSITIVE TRAPS (rule them out explicitly)
- nonce is NOT authorization by itself, BUT a token low-priv users can't read CAN be. Check who can read it.
- \`current_user_can()\` / \`is_admin()\` present on the path => likely gated; verify it actually guards THIS sink.
- Vendor/library code, dead code (handler registered? route reachable?), sanitized-before-sink, literal (non-tainted) reads.
- For "direct SQL write at PUBLIC reach": confirm the AJAX/REST handler is actually registered with a
  \`nopriv\`/no-permission path AND that user input reaches the query unsanitized ($wpdb->prepare absent or misused).

## OUTPUT
Call StructuredOutput exactly once with the schema. For EACH candidate give the entrypoint (exact hook/route),
the privilege required (traced), the guard analysis (traced), the taint path (source -> ... -> sink with
file:line), the impact, the venue_class, a confidence (strong/plausible/weak), and worth_dynamic (true only
if a local Docker PoC could confirm it). Fill class_coverage with ONE honest line per class (say "0 candidates"
vs "not reachable" — they differ). If genuinely nothing, return an empty candidates array and verdict "clean".
`

const TARGETS = [
  {
    slug: 'webinar-ignition', version: '4.16.1', kind: 'plugin', effort: 'high',
    path: `${REPO}/platforms/wordpress/plugins/webinar-ignition`,
    leads: `RICHEST SURFACE THIS ROUND (610 php). Automated engines flagged:
- Unauthenticated (nopriv) AJAX handlers, guard:NONE: webinarignition_answer_attendee_question,
  webinarignition_hold_or_release_console_question, webinarignition_submit_chat_question.
- REST wi/v1 /presence -> wi_rest_presence_callback @ inc/wi-node-push.php:1034 (guard:NONE).
- PUBLIC-reach direct SQL writes: inc/callback.php:4821, inc/callback.php:6291 (fixed option/meta write),
  inc/callback3.php:463, inc/class.WebinarignitionAjax.php:632, inc/class.WebinarignitionAjax.php:834.
- engine1=19 taint candidates, engine4=29 access-control candidates, engine7 axes: nonce=21, poi=33, upload=1, xss=1.
Start by enumerating ALL add_action('wp_ajax_nopriv_...') and register_rest_route with permission_callback
'__return_true' or missing. Trace each to its $wpdb usage. Prioritize unauth SQLi and unauth sensitive writes/reads.
grep hints: grep -rn "wp_ajax_nopriv_\\|register_rest_route\\|permission_callback\\|\\$wpdb->\\|unserialize(" <path>`,
  },
  {
    slug: 'edge-images', version: '5.5.7', kind: 'plugin', effort: 'high',
    path: `${REPO}/platforms/wordpress/plugins/edge-images`,
    leads: `surface 25.0. Dataflow (engine1b) candidates:
- OPTIONS_WRITE: classes/class-admin-page.php:342 (update_option($option,$value)) and :351
  (update_option($option_name,$value)) — check if the option NAME/VALUE is attacker-controlled and whether
  the save handler is gated by capability + nonce. If option name is arbitrary + low/no auth => strong.
- LFI: classes/edge-providers/class-native.php:485 readfile($file_path) — trace $file_path origin; if a
  request param controls path (and extension not forced), this is high value.
- HEADER_INJECTION: class-native.php:480 header('Content-Type: '.$mime_type) and :535 — CRLF in $mime_type?
Read those files fully around the cited lines and trace the entrypoints (AJAX/REST/admin-post) that reach them.`,
  },
  {
    slug: 'bookify', version: '1.4.1', kind: 'plugin', effort: 'high',
    path: `${REPO}/platforms/wordpress/plugins/bookify`,
    leads: `surface 3.5. engine1b flagged PHP Object Injection:
- Controllers/REST/Bookify_Appointments_Rest_API.php:366 -> unserialize($zoom_links) where
  $apointment_data[$key]['zoom_links'] = unserialize($zoom_links). Trace: is $zoom_links from a REST body
  the attacker controls? What is the register_rest_route permission_callback for this route (is it
  __return_true / missing => unauthenticated)? Is a POP gadget chain plausible in bundled code? unserialize +
  attacker string = top-tier (POI). Also enumerate all REST routes and their permission_callbacks for IDOR
  (appointments/bookings are mVDP-eligible IDOR sinks).
grep hints: grep -rn "register_rest_route\\|permission_callback\\|unserialize(\\|\\$wpdb->" <path>`,
  },
  {
    slug: 'branded-social-images', version: '1.2.2', kind: 'plugin', effort: 'medium',
    path: `${REPO}/platforms/wordpress/plugins/branded-social-images`,
    leads: `surface 0.0 but engine7 flagged poi=1 that precision SUPPRESSED as dead code. VERIFY that suppression:
is the unserialize/POI sink truly unreachable (no registered handler/route), or was it wrongly marked dead?
This plugin renders social images (OG images) — look for: unauth image-generation endpoints, SSRF via remote
image/URL fetch (check curl vs wp_safe_remote), font/file path traversal, and any admin-post/AJAX writing options.
grep hints: grep -rn "wp_ajax\\|register_rest_route\\|unserialize(\\|curl_\\|file_get_contents\\|readfile\\|fopen" <path>`,
  },
  {
    slug: 'videowhisper-site-manager', version: '1.2.5', kind: 'plugin', effort: 'medium',
    path: `${REPO}/platforms/wordpress/plugins/videowhisper-site-manager`,
    leads: `surface 0.0, engine8=26 entry points. This is a "Site Manager for ChatGPT" — HIGH suspicion for
SSRF (calls out to APIs) and API-key exposure. Enumerate every AJAX/REST/admin-post entrypoint and its guard.
Specifically hunt: (1) unauth path that READS an API key/secret option into a response (BAC B-type),
(2) SSRF where a request param becomes an outbound URL via raw curl/file_get_contents (check stack + body return),
(3) any command/eval/include with tainted input. 36 php files — read the main plugin file and all handlers.
grep hints: grep -rn "wp_ajax\\|nopriv\\|register_rest_route\\|permission_callback\\|get_option\\|curl_\\|file_get_contents\\|wp_remote" <path>`,
  },
  {
    slug: 'the-events-calendar-category-colors', version: '7.4.2', kind: 'plugin', effort: 'medium',
    path: `${REPO}/platforms/wordpress/plugins/the-events-calendar-category-colors`,
    leads: `surface 0.0, small (30 php). Adds colors to event categories. Look for: settings-save handlers
(admin-post/AJAX) missing nonce/cap => CSRF-to-stored-XSS or options write; any term-meta write reachable by
low-priv; reflected output of category color/CSS without escaping (stored XSS in admin or front-end CSS).
Enumerate entrypoints and guards; be honest if it is genuinely a thin, well-guarded plugin.
grep hints: grep -rn "wp_ajax\\|admin_post\\|update_option\\|update_term_meta\\|echo \\|check_admin_referer\\|current_user_can" <path>`,
  },
  {
    slug: 'modula-final-tiles-migrator', version: '1.0.0', kind: 'plugin', effort: 'low',
    path: `${REPO}/platforms/wordpress/plugins/modula-final-tiles-migrator`,
    leads: `tiny (3 php), surface 0.0. A one-shot "migrate from Final Tiles gallery to Modula" tool. Check the
single migration trigger: is it an AJAX/admin-post action reachable by low-priv or without nonce? Does it do a
bulk DB write / option write / delete that a CSRF or unauth request could fire? Read all 3 files fully.
grep hints: grep -rn "wp_ajax\\|admin_post\\|add_action\\|\\$wpdb->\\|update_option\\|current_user_can\\|nonce" <path>`,
  },
  {
    slug: 'blocksy', version: '2.1.55', kind: 'theme', effort: 'high',
    path: `${REPO}/platforms/wordpress/themes/blocksy`,
    leads: `THEME, 300,000 installs, NOT covered by the plugin bulk scan (theme). 452 php files. Do a FROM-SCRATCH
recon: enumerate every add_action('wp_ajax...'/'wp_ajax_nopriv...'), register_rest_route, admin_post, and any
$_GET/$_POST/$_REQUEST reaching a sink. Blocksy ships a companion demo-import / customizer / dynamic-CSS engine —
classic theme risk areas: (1) demo/starter-site import endpoints (unauth trigger, remote fetch = SSRF, arbitrary
option import), (2) dynamic CSS or "custom code" fields echoed unescaped (stored XSS), (3) AJAX that saves
customizer/options without cap+nonce, (4) file operations in import/export. Focus on inc/, admin/, static/ php.
grep hints: grep -rn "wp_ajax\\|nopriv\\|register_rest_route\\|permission_callback\\|\\$_GET\\|\\$_POST\\|\\$_REQUEST\\|update_option\\|file_get_contents\\|curl_\\|wp_remote\\|unserialize\\|eval(" <path>`,
  },
]

const SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['slug', 'version', 'read_summary', 'class_coverage', 'candidates', 'verdict'],
  properties: {
    slug: { type: 'string' },
    version: { type: 'string' },
    read_summary: { type: 'string', description: 'what files/entrypoints were read and enumerated' },
    class_coverage: {
      type: 'object',
      additionalProperties: false,
      required: ['sqli', 'xss', 'ssrf', 'rce', 'upload', 'poi', 'bac'],
      properties: {
        sqli: { type: 'string' }, xss: { type: 'string' }, ssrf: { type: 'string' },
        rce: { type: 'string' }, upload: { type: 'string' }, poi: { type: 'string' }, bac: { type: 'string' },
      },
    },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['vuln_class', 'file', 'line', 'entrypoint', 'privilege', 'guard_analysis', 'taint_path', 'impact', 'venue_class', 'confidence', 'worth_dynamic'],
        properties: {
          vuln_class: { type: 'string' },
          file: { type: 'string' },
          line: { type: 'integer' },
          entrypoint: { type: 'string' },
          privilege: { type: 'string', description: 'unauthenticated/subscriber/contributor/author/admin (traced)' },
          guard_analysis: { type: 'string' },
          taint_path: { type: 'string' },
          impact: { type: 'string' },
          venue_class: { type: 'string' },
          confidence: { type: 'string', enum: ['strong', 'plausible', 'weak'] },
          worth_dynamic: { type: 'boolean' },
          notes: { type: 'string' },
        },
      },
    },
    verdict: { type: 'string', enum: ['candidates', 'clean'] },
  },
}

phase('DeepRead')
const results = await parallel(TARGETS.map(t => () =>
  agent(
    `${SHARED}\n\n## YOUR TARGET: ${t.slug} v${t.version} (${t.kind})\nSource path (absolute): ${t.path}\n\n### Automated leads to verify/expand:\n${t.leads}\n`,
    { label: `read:${t.slug}`, phase: 'DeepRead', schema: SCHEMA, effort: t.effort }
  )
))

const clean = results.filter(Boolean)
return {
  targets: TARGETS.length,
  returned: clean.length,
  results: clean,
}

"""Third manual-FP batch — customer-reviews-woocommerce 5.115.0 (engine-1 read).

The interesting shape here was an UNAUTHENTICATED handler that reaches maybe_unserialize()
and download_url()/media_handle_sideload(). It was traced end to end before being closed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

SLUG = "customer-reviews-woocommerce"

MEDIA_DOWNLOAD = (
    "wp_ajax_nopriv_cr_auto_download_media_frontend IS unauthenticated and does reach "
    "maybe_unserialize($mediaFile->meta_value) and then download_url() + "
    "media_handle_sideload() - so the shape is right and it was traced to the end. It closes "
    "because the attacker cannot put anything into that meta.\n"
    "The only writer of ivole_review_image / ivole_review_video is CR_Endpoint::create_review "
    "(includes/reviews/class-cr-endpoint.php:340), reached through the REST route "
    "ivole/v1/review, whose permission_callback (:646) requires "
    "$body2->key === $order->get_meta('ivole_secret_key') - a per-order secret, compared with "
    "===, and guarded by ! empty($saved_key) so a missing key cannot match. Without that secret "
    "no URL enters the meta, so there is no attacker-controlled SSRF target and no "
    "attacker-supplied serialized string.\n"
    "What an unauthenticated caller CAN do is force the site to sideload media the vendor cloud "
    "already holds for a given reviewID - the plugin's own intended action, rate-limited by the "
    "cr_download_media_frontend transient to once per 5 minutes. That is missing authorization "
    "without a consequential C/I/A impact, i.e. below every venue's bar; recorded rather than "
    "inflated."
)

VOTER_META = (
    "maybe_unserialize() on the plugin's OWN vote-tracking comment meta "
    "(cr_question_reg_upvoters / cr_question_unreg_upvoters / ivole_review_reg_upvoters and "
    "their downvote twins). The value is written back by update_comment_meta() with a PHP array "
    "(class-cr-qna.php:675), so WordPress does the serialisation and maybe_unserialize() reads "
    "back an array of scalars. The elements are user IDs or $_SERVER['REMOTE_ADDR'] "
    "(class-cr-qna.php:500 and :545) - the connection peer, not a spoofable header - so no "
    "attacker-supplied serialized string ever reaches unserialize(). No object injection."
)

RECAPTCHA_SSRF = (
    "Not SSRF. The request target is the string literal "
    "'https://www.google.com/recaptcha/api/siteverify' (includes/reviews/class-cr-reviews.php:473); "
    "only the POST body carries user input (the captcha response token). The host is not "
    "influenced by the request."
)

FPS = [
    (SLUG, "includes/reviews/class-cr-reviews-media-download.php", 111, MEDIA_DOWNLOAD),
    (SLUG, "includes/qna/class-cr-qna.php", 361, VOTER_META),
    (SLUG, "includes/qna/class-cr-qna.php", 386, VOTER_META),
    (SLUG, "includes/qna/class-cr-qna.php", 608, VOTER_META),
    (SLUG, "includes/qna/class-cr-qna.php", 634, VOTER_META),
    (SLUG, "includes/reviews/class-cr-reviews.php", 721, VOTER_META),
    (SLUG, "includes/reviews/class-cr-reviews.php", 473, RECAPTCHA_SSRF),
]

ok = miss = 0
for target, path, line, reason in FPS:
    r = kb.mark_manual_fp(target, path, line, reason)
    if r == "not_found":
        miss += 1
        print(f"  not_found: {target} {path}:{line}")
    else:
        ok += 1
print(f"marked {ok} manual FP(s); {miss} not found")

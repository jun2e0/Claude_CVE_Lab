#!/usr/bin/env python
"""Second pass: the two remaining candidates are duplicate class-tags on lines already ruled."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

SLUG = "drag-and-drop-multiple-file-upload-contact-form-7"
F = "inc/dnd-upload-cf7.php"

print(kb.mark_manual_fp(SLUG, F, 540,
      "Second class-tag on the same already-ruled line (lfi). dnd_logs() opens a fixed path: "
      "dnd_get_upload_dir()['upload_dir'] . '/logs.txt'. No request data reaches the path, so it is "
      "neither LFI nor traversal."))
print(kb.mark_manual_fp(SLUG, F, 541,
      "Second class-tag on the same already-ruled line (path_traversal). fwrite() writes the message into "
      "that fixed log file; the value is never used as a path and never echoed."))

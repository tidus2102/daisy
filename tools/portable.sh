#!/bin/bash
# tools/portable.sh <installed X.app> <output folder>: a copy of a converted app that runs on another Mac.
# An installed app keeps the program's files outside itself (the folder named in Contents/Resources/daisy-root), so a
# copy of the .app alone found nothing on another Mac and closed at once. The copy carries those files in
# Contents/Resources/game; on its first launch there the runtime (runtime/loader.c) puts them in that user's
# ~/Library/Application Support/DAISY/Games/<name>, where saves and settings are written.
set -e
A="${1%/}"; O="${2:-.}"
[ -f "$A/Contents/Resources/daisy-root" ] || { echo "not a converted app: $A" >&2; exit 1; }
R=$(head -n1 "$A/Contents/Resources/daisy-root"); [ -d "$R/data" ] || { echo "the program's files are not at $R/data" >&2; exit 1; }
mkdir -p "$O"; D="$O/$(basename "$A")"; rm -rf "$D"
/usr/bin/ditto "$A" "$D"
/usr/bin/ditto "$R/data" "$D/Contents/Resources/game"
codesign -s - -f --deep "$D" >/dev/null 2>&1 || codesign -s - -f "$D"
xattr -cr "$D" 2>/dev/null || true
echo "$D ($(du -sh "$D" | cut -f1))"

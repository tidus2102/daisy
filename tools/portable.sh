#!/bin/bash
# tools/portable.sh <installed X.app> <output folder>: a copy of a converted app that runs on another Mac.
# An installed app keeps the program's files outside itself (the folder named in Contents/Resources/daisy-root), so a
# copy of the .app alone found nothing on another Mac and closed at once. The copy carries those files in
# Contents/Resources/game and reads them from there; that user's ~/Library/Application Support/DAISY/Games/<name> gets
# only what the program writes (saves, settings) and the shaders learned here (runtime/loader.c).
set -e
A="${1%/}"; O="${2:-.}"
[ -f "$A/Contents/Resources/daisy-root" ] || { echo "not a converted app: $A" >&2; exit 1; }
R=$(head -n1 "$A/Contents/Resources/daisy-root"); [ -d "$R/data" ] || { echo "the program's files are not at $R/data" >&2; exit 1; }
mkdir -p "$O"; D="$O/$(basename "$A")"; rm -rf "$D"
/usr/bin/ditto "$A" "$D"
/usr/bin/ditto "$R/data" "$D/Contents/Resources/game"
# they are read from there, never written (runtime: link_tree, pe2_cow); read-only, so a write that slipped past would
# fail rather than change the signed app. Folders stay writable, so the app can still be deleted.
find "$D/Contents/Resources/game" -name .DS_Store -delete; find "$D/Contents/Resources/game" -type f -exec chmod a-w {} +
# the shaders learned here, the program's settings and its saves, put in place beside the files on the first launch there
[ -d "$R/learn" ] && /usr/bin/ditto "$R/learn" "$D/Contents/Resources/learn"
[ -f "$R/registry.txt" ] && cp "$R/registry.txt" "$D/Contents/Resources/registry.txt"
[ -d "$R/Documents and Settings" ] && /usr/bin/ditto "$R/Documents and Settings" "$D/Contents/Resources/saves"
codesign -s - -f --deep "$D" >/dev/null 2>&1 || codesign -s - -f "$D"
xattr -cr "$D" 2>/dev/null || true
echo "$D ($(du -sh "$D" | cut -f1))"

#!/bin/bash
# convert.sh <Windows game folder, installer or archive | old 32-bit Mac .app or .dmg>   |   --check   |   --install-tools   |   --send-logs
# What DAISY.app runs: unpack the game (intake.py), rewrite and build it for the Mac (daisy64.py, on this Mac),
# and install <title>.app in /Applications (~/Applications when that is not writable), its files in
# ~/Library/Application Support/DAISY/Games/<title>.
# Python, capstone and 7-Zip ship inside the app; only Apple's compiler (Command Line Tools) comes from the system.
# Output the app reads: "STAGE <text>", "PROGRESS <0-100>", and last "DONE <folder>" or "FAILED: <reason>".
# The machine code of a converted program, for 32-bit and 64-bit programs alike: native code for the Mac it is
# converted on (arm64 on Apple silicon, x86_64 on Intel). hw.optional.arm64 is 1 on Apple silicon even when this script
# runs under Rosetta. DAISY_ARCH overrides it: x86_64 (through Rosetta on Apple silicon), arm64, or universal (both).
# Plug-ins keep x86_64 unless DAISY_ARCH says otherwise: their arm64 build has not been run in a host yet.
if [ -n "$DAISY_ARCH" ]; then ARCH="$DAISY_ARCH"
elif [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then ARCH=arm64
else ARCH=x86_64; fi
A64="$ARCH"; PARCH="${DAISY_ARCH:-x86_64}"
R="$(cd "$(dirname "$0")" && pwd)"; K="$HOME/Library/Application Support/DAISY"; OUT="${DAISY_GAMES:-$HOME/Library/Application Support/DAISY/Games}"
# the app goes where Mac software goes, so Launchpad and Spotlight list it; the program's own files (game data,
# saves it writes, learned shaders) stay in Application Support, named by Contents/Resources/daisy-root
APPS="${DAISY_APPS:-/Applications}"; [ -w "$APPS" ] || APPS="$HOME/Applications"
[ -n "$DAISY_TMP" ] && export TMPDIR="$DAISY_TMP/"   # the compiler's own temporary files go with the build, not to the system disk
install_app() {   # install_app <title> <work folder>: the .app in $1.app moves to $APPS, signed in place
    printf '%s\n' "$2" > "$1.app/Contents/Resources/daisy-root"
    mkdir -p "$APPS"; rm -rf "$APPS/$1.app"; mv "$1.app" "$APPS/$1.app" || { echo "FAILED: could not install $1 in $APPS"; exit 1; }
    codesign -s - -f --deep "$APPS/$1.app" >/dev/null 2>&1 || codesign -s - -f "$APPS/$1.app" >/dev/null 2>&1
    echo "PROGRESS 100"; echo "DONE $APPS/$1.app"
}
PY="${DAISY_PY:-$R/py/$(uname -m)/bin/python3}"; export PYTHONDONTWRITEBYTECODE=1 PATH="$R/bin:/usr/bin:/bin:/usr/sbin:/sbin"   # system tools only, as on any Mac

check() {
    local rc=0
    if ! xcode-select -p >/dev/null 2>&1 || ! xcrun -f clang >/dev/null 2>&1; then echo "NEED clang"; rc=1; fi
    "$PY" -I -B -c 'import capstone' >/dev/null 2>&1 || { echo "BROKEN python or capstone missing from the app"; rc=1; }
    return $rc
}
[ "$1" = --check ] && { check; exit $?; }
[ "$1" = --install-tools ] && { xcode-select --install >/dev/null 2>&1; exit 0; }   # Apple's own installer dialog
[ "$1" = --send-logs ] && { "$PY" -I -B "$R/kit/tools/sendlogs.py" "$2" "$3" "$4"; exit $?; }   # the Send logs button: <version> <notes> <contact>
[ -e "$1" ] || { echo "FAILED: nothing at $1"; exit 1; }
check >/dev/null || { echo "FAILED: Apple's developer tools are not installed yet"; exit 1; }

echo "STAGE Preparing"; echo "PROGRESS 0"
mkdir -p "$K"; rsync -a --delete "$R/kit/" "$K/kit/" || { echo "FAILED: could not copy the tools"; exit 1; }
W="${DAISY_WORK:-$K/work}"; rm -rf "$W"; mkdir -p "$W"   # DAISY_WORK: a separate folder, so two conversions can run at once
# ---- plug-ins: old 32-bit Mac VST 2 bundles (.vst) and Windows VST 2 plug-ins (.dll), given alone, in a folder, a
# zip or a disk image. Each becomes a 64-bit VST 2 in ~/Library/Audio/Plug-Ins/VST and, for an effect or instrument,
# an Audio Unit in .../Components. A 64-bit host reserves the low 4 GB the rewritten code needs, so the plug-in a host
# loads is a small shim (kit/m32/shim) and the rewritten plug-in runs beside it as Contents/Helpers/<Name>-host (a
# Windows plug-in's own files beside it in Contents/Helpers/data). Its editor runs in the helper and shows in the
# host's plug-in window (shim/editview.m).
PLUGS=(); PD=""
winscan() { while IFS= read -r l; do PLUGS+=("win${l%% *}|${l#* }"); done < <("$PY" -I -B "$K/kit/tools/winplug.py" scan "$@" 2>/dev/null); }
macscan() { while IFS= read -r p; do PLUGS+=("mac|$p"); done < <(find "$1" -maxdepth 3 -name '*.vst' -type d 2>/dev/null); }
noapps() { [ -z "$(find "$1" -maxdepth 3 \( -name '*.app' -o \( -iname '*.exe' ! -iname 'unins*' \) \) 2>/dev/null | head -1)" ]; }
case "$1" in
*.vst|*.vst/) PLUGS=("mac|${1%/}");;
*.[dD][lL][lL]) winscan "$1";;
*.[zZ][iI][pP])
    mkdir -p "$W/unzip" && ditto -x -k "$1" "$W/unzip" 2>/dev/null && noapps "$W/unzip" && { macscan "$W/unzip"; winscan "$W/unzip"; };;
*.[dD][mM][gG])
    PD=$(hdiutil attach -nobrowse -readonly -noautoopen "$1" 2>/dev/null | grep -o '/Volumes/.*' | head -1)
    if [ -n "$PD" ] && [ -z "$(find "$PD" -maxdepth 2 -name '*.app' -type d 2>/dev/null | head -1)" ]; then
        mkdir -p "$W/dmg"; while IFS= read -r p; do cp -R "$p" "$W/dmg/" && PLUGS+=("mac|$W/dmg/$(basename "$p")"); done < <(find "$PD" -maxdepth 3 -name '*.vst' -type d 2>/dev/null)
        [ ${#PLUGS[@]} -gt 0 ] || { cp -R "$PD/." "$W/dmg/" 2>/dev/null; winscan "$W/dmg"; }
    fi
    [ -n "$PD" ] && hdiutil detach "$PD" -quiet;;
*)  if [ -d "$1" ] && noapps "$1"; then macscan "$1"; winscan "$1"; fi;;
esac
plugins_run() {   # converts and installs everything in PLUGS, then ends the run
    PLUG="${DAISY_PLUGINS:-$HOME/Library/Audio/Plug-Ins}"; done_n=0; total=${#PLUGS[@]}; k=0; made=""
    for E in "${PLUGS[@]}"; do
        kind="${E%%|*}"; V="${E#*|}"; k=$((k + 1))
        case "$kind" in mac) t=$(basename "$V" .vst);; *) t=$(basename "$V"); t="${t%.*}";; esac
        n=$(printf '%s' "$t" | tr -cd 'A-Za-z0-9._ -' | cut -c1-48); [ -n "$n" ] || continue
        B=$(mktemp -d "${DAISY_TMP:-/tmp}/daisy.XXXXXX") || exit 1
        RES=""; DATA=""
        case "$kind" in
        mac)
            exe=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$V/Contents/Info.plist" 2>/dev/null); [ -f "$V/Contents/MacOS/$exe" ] || exe=$(ls "$V/Contents/MacOS" | head -1)
            x="$V/Contents/MacOS/$exe"; ar=$(lipo -archs "$x" 2>/dev/null) || { rm -rf "$B"; continue; }
            case " $ar " in *" x86_64 "*|*" arm64 "*) echo "SKIP $t: it already has a 64-bit version"; rm -rf "$B"; continue;; esac
            case " $ar " in *" i386 "*) ;; *) echo "SKIP $t: no 32-bit Intel code"; rm -rf "$B"; continue;; esac
            echo "STAGE Rewriting $t"; echo "PROGRESS $((5 + 85 * (k - 1) / total))"
            case "$ar" in i386) cp "$x" "$B/thin";; *) lipo -thin i386 "$x" -o "$B/thin" || { rm -rf "$B"; continue; };; esac
            if ! MACOSX_DEPLOYMENT_TARGET=13.0 "$PY" -I -B "$K/kit/tools/build_m32.py" --plugin "$B/thin" "$B/o" > "$B/build.log" 2>&1 || [ ! -x "$B/o/program" ]; then
                echo "SKIP $t: could not be rewritten ($(grep -m1 -E 'error|not supported' "$B/build.log"))"; rm -rf "$B"; continue
            fi
            HELPER="$B/o/program"; RES="$V/Contents/Resources";;
        win32)
            echo "STAGE Rewriting $t"; echo "PROGRESS $((5 + 85 * (k - 1) / total))"
            "$PY" -I -B "$K/kit/tools/winplug.py" stage "$V" "$B/data" || { echo "SKIP $t: could not copy its files"; rm -rf "$B"; continue; }
            if ! MACOSX_DEPLOYMENT_TARGET=13.0 "$PY" -I -B "$K/kit/tools/build.py" "$B/data" "$B/o" "$(basename "$V")" --auto --plugin --arch "$PARCH" > "$B/build.log" 2>&1; then :; fi
            HELPER="$B/o/$(printf '%s' "$t" | tr 'A-Z' 'a-z')"
            [ -x "$HELPER" ] || { echo "SKIP $t: could not be rewritten ($(grep -m1 -E 'error|FAILED|not supported' "$B/build.log"))"; rm -rf "$B"; continue; }
            ln -s ../data "$B/o/data"; DATA="$B/data";;
        win64)
            echo "STAGE Rewriting $t"; echo "PROGRESS $((5 + 85 * (k - 1) / total))"
            "$PY" -I -B "$K/kit/tools/winplug.py" stage "$V" "$B/data" || { echo "SKIP $t: could not copy its files"; rm -rf "$B"; continue; }
            MACOSX_DEPLOYMENT_TARGET=13.0 DAISY_HOST=local DAISY_OUT="$B/o" DAISY_SYS="$K/kit/sys" "$PY" -I -B "$K/kit/tools/daisy64.py" "$B/data" "$(basename "$V")" "$n" --plugin --arch "$PARCH" > "$B/build.log" 2>&1
            HELPER="$B/o/$n.app/Contents/MacOS/$n"
            [ -x "$HELPER" ] || { echo "SKIP $t: could not be rewritten ($(grep -m1 -E 'error|failed|not supported' "$B/build.log"))"; rm -rf "$B"; continue; }
            ln -s "$B/o/data" "$(dirname "$HELPER")/data"; DATA="$B/o/data";;
        *)  rm -rf "$B"; continue;;
        esac
        # the rewritten plug-in on its own, once: it must open and answer with its identity before it is installed
        info=$(cd "$(dirname "$HELPER")" && M32_VST_FRAMES=2048 M32_VST_INFO="$B/daisy-plugin.info" "$HELPER" 2>&1); id=$(printf '%s\n' "$info" | sed -n 's/^vst: AEffect at [^,]*, id \(....\),.*/\1/p' | head -1)
        flags=$(printf '%s\n' "$info" | sed -n 's/.*flags 0x\([0-9a-f]*\)$/\1/p' | head -1); vendor=$(printf '%s\n' "$info" | sed -n "s/.*vendor '\(.*\)'$/\1/p" | head -1)
        nin=$(printf '%s\n' "$info" | sed -n 's/.*parameters, \([0-9]*\) in,.*/\1/p' | head -1)
        [ -n "$id" ] || { echo "SKIP $t: the rewritten plug-in did not open"; printf '%s\n' "$info" | tail -3 >> "$B/build.log"; cp "$B/build.log" "$K/last-build.log" 2>/dev/null; rm -rf "$B"; continue; }
        printf '%s' "$id" | LC_ALL=C grep -q '^[ -~]\{4\}$' || id=dsy0
        manu=$(printf '%s' "$vendor" | LC_ALL=C tr -cd 'A-Za-z0-9' | cut -c1-4); manu=$(printf '%-4s' "$manu" | tr ' ' '0'); manu="$(printf '%s' "${manu:0:1}" | tr a-z A-Z)${manu:1}"
        [ "$manu" = 0000 ] && manu=Dsy0
        # each plug-in's editor classes get names of their own: a host loads many converted plug-ins at once
        cls=$(printf '%s%s' "$n" "$id" | LC_ALL=C tr -cd 'A-Za-z0-9'); VIEW=(-DDV_CLASS="DaisyEditView_$cls" -DDV_FACTORY="DaisyViewFactory_$cls")
        helper_in() {   # helper_in <bundle Contents>: the rewritten plug-in and, for a Windows one, its files
            cp "$HELPER" "$1/Helpers/$n-host"; strip -S "$1/Helpers/$n-host" 2>/dev/null
            [ -n "$DATA" ] && cp -R "$DATA" "$1/Helpers/data"
            codesign -s - -f "$1/Helpers/$n-host" >/dev/null 2>&1
        }
        # VST 2: the shim, the helper, the plug-in's own Info.plist and resources
        S="$B/$n.vst/Contents"; mkdir -p "$S/MacOS" "$S/Helpers" "$S/Resources"
        [ -n "$RES" ] && cp -R "$RES/." "$S/Resources/" 2>/dev/null
        if [ "$kind" = mac ] && cp "$V/Contents/Info.plist" "$S/Info.plist" 2>/dev/null; then :; else printf '<?xml version="1.0"?><plist version="1.0"><dict/></plist>' > "$S/Info.plist"; fi
        plutil -convert xml1 "$S/Info.plist" 2>/dev/null
        for kv in "CFBundleExecutable string $n" "CFBundlePackageType string BNDL" "CFBundleIdentifier string daisy.vst.$(printf '%s' "$n" | tr -cd 'A-Za-z0-9')" "CFBundleName string $n"; do set -- $kv
            /usr/libexec/PlistBuddy -c "Set :$1 $3" "$S/Info.plist" >/dev/null 2>&1 || /usr/libexec/PlistBuddy -c "Add :$1 $2 $3" "$S/Info.plist" >/dev/null 2>&1
        done
        printf 'BNDL????' > "$S/PkgInfo"; helper_in "$S"
        clang -bundle -O2 -arch x86_64 -arch arm64 -mmacosx-version-min=11.0 "${VIEW[@]}" "$K/kit/m32/shim/vstshim.c" "$K/kit/m32/shim/editview.m" -framework Cocoa -o "$S/MacOS/$n" >> "$B/build.log" 2>&1 \
            || clang -bundle -O2 -mmacosx-version-min=11.0 "${VIEW[@]}" "$K/kit/m32/shim/vstshim.c" "$K/kit/m32/shim/editview.m" -framework Cocoa -o "$S/MacOS/$n" >> "$B/build.log" 2>&1 || { echo "SKIP $t: the shim did not build"; rm -rf "$B"; continue; }
        codesign -s - -f --deep "$B/$n.vst" >/dev/null 2>&1
        mkdir -p "$PLUG/VST"; rm -rf "$PLUG/VST/$n.vst"; mv "$B/$n.vst" "$PLUG/VST/$n.vst" || { echo "FAILED: could not install $n in $PLUG/VST"; exit 1; }
        made="$made $n.vst"
        # Audio Unit: an effect ('aufx') or, for a synth (effFlagsIsSynth), an instrument ('aumu') played by MIDI
        autype=""; [ $(( 0x${flags:-0} & 0x100 )) != 0 ] && autype=aumu; [ -z "$autype" ] && [ "${nin:-0}" -gt 0 ] && autype=aufx
        if [ -n "$autype" ]; then
            C="$B/$n.component/Contents"; mkdir -p "$C/MacOS" "$C/Helpers" "$C/Resources"
            [ -n "$RES" ] && cp -R "$RES/." "$C/Resources/" 2>/dev/null
            cp "$B/daisy-plugin.info" "$C/Resources/"   # what the unit tells hosts before its helper runs
            cat > "$C/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$n</string>
<key>CFBundleIdentifier</key><string>daisy.au.$(printf '%s' "$n" | tr -cd 'A-Za-z0-9')</string>
<key>CFBundleName</key><string>$n</string>
<key>CFBundlePackageType</key><string>BNDL</string>
<key>CFBundleVersion</key><string>1.0</string>
<key>AudioComponents</key><array><dict>
<key>type</key><string>$autype</string><key>subtype</key><string>$id</string><key>manufacturer</key><string>$manu</string>
<key>name</key><string>${vendor:-DAISY}: $n</string><key>description</key><string>$n (converted plug-in)</string>
<key>version</key><integer>65536</integer><key>factoryFunction</key><string>M32AUFactory</string>
</dict></array>
</dict></plist>
PLIST
            helper_in "$C"
            if clang -bundle -O2 -arch x86_64 -arch arm64 -mmacosx-version-min=11.0 -DDV_AU "${VIEW[@]}" "$K/kit/m32/shim/aushim.c" "$K/kit/m32/shim/editview.m" -framework AudioToolbox -framework AudioUnit -framework Cocoa -framework CoreFoundation -o "$C/MacOS/$n" >> "$B/build.log" 2>&1 \
               || clang -bundle -O2 -mmacosx-version-min=11.0 -DDV_AU "${VIEW[@]}" "$K/kit/m32/shim/aushim.c" "$K/kit/m32/shim/editview.m" -framework AudioToolbox -framework AudioUnit -framework Cocoa -framework CoreFoundation -o "$C/MacOS/$n" >> "$B/build.log" 2>&1; then
                codesign -s - -f --deep "$B/$n.component" >/dev/null 2>&1
                mkdir -p "$PLUG/Components"; rm -rf "$PLUG/Components/$n.component"; mv "$B/$n.component" "$PLUG/Components/$n.component" && made="$made $n.component"
                echo "AU $n $autype $id $manu"
            fi
        fi
        rm -rf "$B"; done_n=$((done_n + 1))
    done
    rm -rf "$W"
    [ $done_n -gt 0 ] || { echo "FAILED: none of these plug-ins could be converted"; exit 1; }
    killall -9 AudioComponentRegistrar >/dev/null 2>&1    # the system rereads the Components folder
    echo "PROGRESS 100"; echo "DONE $PLUG ($done_n plug-ins:$made)"; exit 0
}
[ ${#PLUGS[@]} -gt 0 ] && plugins_run
rm -rf "$W/unzip" "$W/dmg"
# ---- an old 32-bit Mac program: an .app (or a disk image holding one) whose code is 32-bit Intel only ----
MA="$1"; DMG=""
case "$1" in *.[dD][mM][gG])
    DMG=$(hdiutil attach -nobrowse -readonly -noautoopen "$1" 2>/dev/null | grep -o '/Volumes/.*' | head -1)
    [ -n "$DMG" ] && MA=$(find "$DMG" -maxdepth 2 -name '*.app' -type d | head -1)
    [ -n "$MA" ] && { cp -R "$MA" "$W/" && MA="$W/$(basename "$MA")"; }
    [ -n "$DMG" ] && hdiutil detach "$DMG" -quiet
    [ -d "$MA/Contents/MacOS" ] || { echo "FAILED: no Mac app found in that disk image"; exit 1; };;
esac
if [ -d "$MA/Contents/MacOS" ]; then
    t=$(basename "${MA%/}"); t="${t%.app}"; t=$(printf '%s' "$t" | tr -d '/:'); n=$(printf '%s' "$t" | tr -cd 'A-Za-z0-9' | cut -c1-24); [ -n "$n" ] || n=game
    case "$t" in ''|.|..|-*|*/*) t="$n";; esac
    D="$OUT/$t"; B=$(mktemp -d "${DAISY_TMP:-/tmp}/daisy.XXXXXX") || exit 1; : > "$B/build.log"
    echo "STAGE Reading $t"; echo "PROGRESS 5"
    main=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$MA/Contents/Info.plist" 2>/dev/null); ok=""; any32=""; has64=""
    # The libraries the app ships inside it (Frameworks): rewritten with the program, 32-bit Intel ones only.
    libs=(); k=0; kind=""
    while IFS= read -r f; do
        ar=$(lipo -archs "$f" 2>/dev/null) || continue; case " $ar " in *" i386 "*) ;; *) continue;; esac
        k=$((k + 1)); lt="$B/lib$k"; case "$ar" in i386) cp "$f" "$lt";; *) lipo -thin i386 "$f" -o "$lt" || continue;; esac; libs+=(--lib "$lt")
    done < <(find "$MA/Contents/Frameworks" -type f -perm -u+x 2>/dev/null | grep -v '/Headers/\|/Resources/' | sort -u)
    # First pass: an SDL game anywhere in the bundle (an SDL game often ships a Cocoa launcher as the bundle's main
    # program). Second pass: the bundle's own program as a Cocoa or Carbon app, with its libraries.
    for pass in sdl app; do
        for x in "$MA/Contents/MacOS/$main" "$MA/Contents/MacOS"/*; do   # the bundle's own program first, then the others in it
            [ -f "$x" ] || continue; ar=$(lipo -archs "$x" 2>/dev/null) || continue
            case " $ar " in *" x86_64 "*|*" arm64 "*) has64=1; continue;; esac
            case " $ar " in *" i386 "*) ;; *) continue;; esac
            any32=1; thin="$B/thin"; case "$ar" in i386) cp "$x" "$thin";; *) lipo -thin i386 "$x" -o "$thin" || continue;; esac
            # only programs (Mach-O file type 2): a library beside the program (Firefox keeps a 14 MB XUL there) is
            # not a program to try, and rewriting it only to find no main took over half an hour
            [ "$(od -An -tu4 -j12 -N4 "$thin" | tr -d ' ')" = 2 ] || continue
            echo "STAGE Rewriting $(basename "$x")"; echo "PROGRESS 15"
            if [ $pass = sdl ]; then
                M32_REQUIRE_SDL=1 MACOSX_DEPLOYMENT_TARGET=13.0 "$PY" -I -B "$K/kit/tools/build_m32.py" "$thin" "$B/o" >> "$B/build.log" 2>&1 && [ -x "$B/o/program" ] && { ok=1; break 2; }
            else
                MACOSX_DEPLOYMENT_TARGET=13.0 "$PY" -I -B "$K/kit/tools/build_m32.py" "$thin" "$B/o" "${libs[@]}" >> "$B/build.log" 2>&1 && [ -x "$B/o/program" ] && { ok=1; kind=app; break 2; }
                rm -rf "$B/o"; break                  # an app is its bundle's own program, not a helper beside it
            fi
            rm -rf "$B/o"
        done
    done
    cp "$B/build.log" "$K/last-build.log" 2>/dev/null
    if [ -z "$ok" ]; then
        [ -z "$any32" ] && [ -n "$has64" ] && { echo "FAILED: this app already has a 64-bit version; it does not need converting"; exit 1; }
        [ -z "$any32" ] && { echo "FAILED: no 32-bit Intel program in this app (PowerPC-only apps are not supported)"; exit 1; }
        grep -E "not supported|error|ndefined" "$B/build.log" | head -4; echo "FAILED: this 32-bit Mac app is not a kind DAISY can convert yet"; exit 1
    fi
    echo "STAGE Building the Mac app"; echo "PROGRESS 90"
    mkdir -p "$B/$n.app/Contents/MacOS" "$B/$n.app/Contents/Resources" "$B/data"
    cp "$B/o/program" "$B/$n.app/Contents/MacOS/$n"
    if [ "$kind" = app ]; then       # a Cocoa or Carbon app: its own Info.plist (document types, main nib) and resources
        cp -R "$MA/Contents/Resources/." "$B/$n.app/Contents/Resources/" 2>/dev/null; cp "$MA/Contents/Info.plist" "$B/$n.app/Contents/Info.plist"
        plutil -convert xml1 "$B/$n.app/Contents/Info.plist" 2>/dev/null
        for kv in "CFBundleExecutable string $n" "LSMinimumSystemVersion string 13.0"; do set -- $kv
            /usr/libexec/PlistBuddy -c "Set :$1 $3" "$B/$n.app/Contents/Info.plist" >/dev/null 2>&1 || /usr/libexec/PlistBuddy -c "Add :$1 $2 $3" "$B/$n.app/Contents/Info.plist" >/dev/null 2>&1
        done
        /usr/libexec/PlistBuddy -c "Delete :LSRequiresCarbon" "$B/$n.app/Contents/Info.plist" >/dev/null 2>&1
    else
        cp -R "$MA/Contents/Resources/." "$B/data/" 2>/dev/null
        printf '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>%s</string><key>CFBundleIdentifier</key><string>daisy.%s</string><key>CFBundleName</key><string>%s</string><key>CFBundlePackageType</key><string>APPL</string><key>LSMinimumSystemVersion</key><string>13.0</string><key>NSHighResolutionCapable</key><false/></dict></plist>' "$n" "$n" "$n" > "$B/$n.app/Contents/Info.plist"
    fi
    echo "STAGE Finishing"; echo "PROGRESS 97"
    rm -rf "$B/o" "$B/thin" "$B"/lib[0-9]* "$B/build.log" "$W"; [ -d "$D/data" ] && cp -Rn "$D/data/." "$B/data/" 2>/dev/null   # files the user added to data are kept
    rm -rf "$D"; mkdir -p "$OUT"; mv "$B" "$D"; chmod 755 "$D"; cd "$D" || exit 1
    [ "$n" = "$t" ] || mv "$n.app" "$t.app"
    /usr/libexec/PlistBuddy -c "Set :CFBundleName $t" "$t.app/Contents/Info.plist" >/dev/null 2>&1
    # App Nap stretched the timers of a program whose window was covered (Audacity sat on its splash screen for
    # minutes, each start-up sleep taking seconds): a converted program keeps its timing in the background, as on Windows
    /usr/libexec/PlistBuddy -c "Add :LSAppNapIsDisabled bool true" "$t.app/Contents/Info.plist" >/dev/null 2>&1
    # plain http:// is allowed, as it is on Windows and on the Macs these old apps came from (App Transport Security
    # refused TrackMania's master server, http://nations.trackmaniaforever.com, so the game said it was not online)
    /usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity dict" -c "Add :NSAppTransportSecurity:NSAllowsArbitraryLoads bool true" "$t.app/Contents/Info.plist" >/dev/null 2>&1
    # the app's own icon: an app bundle keeps its own Info.plist and icon; an SDL game gets the largest .icns its bundle
    # carried (now in data); DAISY's only when there is none
    if [ "$kind" != app ]; then
        ic=$(ls -S "$D/data"/*.icns 2>/dev/null | head -1); [ -n "$ic" ] || ic="$R/daisy.icns"
        [ -f "$ic" ] && cp "$ic" "$t.app/Contents/Resources/AppIcon.icns" && /usr/libexec/PlistBuddy -c 'Add :CFBundleIconFile string AppIcon' "$t.app/Contents/Info.plist" >/dev/null 2>&1
    fi
    strip -S "$t.app/Contents/MacOS/"* 2>/dev/null; install_app "$t" "$D"; exit 0
fi
echo "STAGE Unpacking $(basename "$1")"; echo "PROGRESS 2"
# unpacking reports by size: a folder copies 1:1; an installer or archive is assumed to expand to about 2.5x
src=$(du -sk "$1" | cut -f1); [ -d "$1" ] || src=$((src * 5 / 2)); [ "$src" -gt 0 ] || src=1
( while sleep 1; do n=$(du -sk "$W/game" 2>/dev/null | cut -f1); echo "PROGRESS $((2 + 10 * ${n:-0} / src > 11 ? 11 : 2 + 10 * ${n:-0} / src))"; done ) & mon=$!
j=$("$PY" -I -B "$K/kit/tools/intake.py" "$1" "$W/game" 2>"$W/intake.err"); rc=$?; kill $mon 2>/dev/null; wait $mon 2>/dev/null; j=$(printf '%s\n' "$j" | tail -1)
get() { "$PY" -I -B -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$j" "$1"; }
# a plug-in installer: what it unpacked holds VST plug-ins and no program of its own (at most its setup/uninstaller)
if [ -d "$W/game" ]; then
    gexe=$( [ $rc = 0 ] && [ -n "$j" ] && get exe )
    if [ -z "$gexe" ] || printf '%s' "$gexe" | grep -qi 'unins\|setup\|install'; then
        PLUGS=(); winscan "$W/game"; macscan "$W/game"; [ ${#PLUGS[@]} -gt 0 ] && plugins_run
    fi
fi
# intake says why it stopped (a lone program in Downloads, a DRM-locked program, nothing to unpack); else the general reason
[ $rc = 0 ] && [ -n "$j" ] || { why=$(tail -1 "$W/intake.err" 2>/dev/null); [ -n "$why" ] || why="could not unpack or find the game's program"; echo "FAILED: $why"; exit 1; }
f=$(get folder); exe=$(get exe); bits=$(get bits); top=$(get top); [ -n "$top" ] || top="$f"
# A dropped folder is the game's whole folder even when its program sits in a sub-folder (files beside that
# sub-folder belong to the game too); an unpacked archive or installer likewise.
whole="$1"; [ -d "$1" ] || whole="$W/game"; whole=$(cd "$whole" 2>/dev/null && pwd -P); ff=$(cd "$f" 2>/dev/null && pwd -P)
case "$ff/" in "$whole"/*) [ "$bits" = 64 ] && top="$whole";; esac
[ -n "$exe" ] || { echo "FAILED: no Windows program found"; exit 1; }
# a Steam download: the game's app id beside its program (steam_appid.txt), so the Steam bridge can tell Steam for Mac
# which game this is, as Steam's own SDK has a developer do on Windows
if ls "$f"/[sS]team_api*.dll >/dev/null 2>&1 && [ ! -f "$f/steam_appid.txt" ]; then
    aid=$("$PY" -I -B "$K/kit/tools/steam_appid.py" "$f" "$top" 2>/dev/null)
    [ -n "$aid" ] && printf '%s\n' "$aid" > "$f/steam_appid.txt" 2>/dev/null
fi
[ "$bits" = 64 ] || [ "$bits" = 32 ] || { echo "FAILED: $exe is not a 32-bit or 64-bit Windows program"; exit 1; }
echo "PROGRESS 12"

# the title is what the user dropped: a folder's name, an archive's or installer's name, or a bare .exe's folder
in="${1%/}"
if [ -d "$in" ]; then in=$(basename "$in")
     # a folder with a generic name is titled after its program instead (Compil32.exe in "data" becomes Compil32)
     case "$(printf '%s' "$in" | tr 'A-Z' 'a-z')" in data|bin|bin64|bin32|x64|x86|x86_64|win64|win32|binaries|program|programs|app|files|game|release|tmp|'') e0=$(basename "$exe"); in="${e0%.*}";; esac
else n0=$(basename "$in"); n0="${n0%.*}"; in=$(basename "$(dirname "$in")")
     # a bare .exe is titled after itself: titled after its folder, every program dropped from one folder became
     # the same app and overwrote the others ("w32"). Only a generic name (game.exe, launcher.exe) takes the folder's.
     case "$1" in *.[eE][xX][eE]) case "$(printf '%s' "$n0" | tr 'A-Z' 'a-z')" in game|launcher|start|play|run|main|app|client|program|setup|install|installer) case "$in" in Downloads|Desktop|Documents|bin|x64|x86_64|Win64|Binaries|tmp|'') in="$n0";; esac;; *) in="$n0";; esac;; *) in="$n0";; esac
fi
t="${DAISY_TITLE:-$in}"; t=$(printf '%s' "$t" | tr -d '/:'); n=$(printf '%s' "$t" | tr -cd 'A-Za-z0-9' | cut -c1-24); [ -n "$n" ] || n=game
case "$t" in ''|.|..|-*|*/*) t="$n";; esac   # the folder below is replaced: it must be a plain child of OUT
D="$OUT/$t"; B=$(mktemp -d "${DAISY_TMP:-/tmp}/daisy.XXXXXX") || exit 1
# a failed conversion leaves its copy of the game behind; four of them filled a 1 TB disk and the next conversion
# could not even copy its files. On success the folder has been moved into place, so this removes nothing.
trap 'rm -rf "$B"' EXIT
echo "STAGE Rewriting $exe"
# daisy64 prints "@P <stage> <fraction>"; each stage owns a slice of the bar: rewrite 12-50, copy 50-60, compile 60-97
known=$("$PY" -I -B -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2].lower(), ""))' "$K/kit/tools/known.json" "$exe" 2>/dev/null)   # start-up settings a known program needs
# libraries in sub-folders (add-ins the program loads by name: "plugins", Qt "platforms"...) are built in too
plug=""; np=$(find "$top" -mindepth 2 -maxdepth 4 -iname '*.dll' 2>/dev/null | head -400 | wc -l); [ "$np" -gt 0 ] && [ "$np" -lt 400 ] && plug="--plugins"
# Direct3D 12 and the Direct3D 11 stages that go through it (tessellation, geometry shaders): requests a run of the
# program recorded are built into converted shaders now, with the shader tools inside DAISY (kit/sc)
sc=""; if [ -d "$D/learn" ] && ls "$D/learn" 2>/dev/null | grep -q '\.req'; then rm -rf "$B/sc"; cp -R "$D/learn" "$B/sc" && sc="--sc $B/sc"; fi
export DAISY_DXC="$K/kit/sc/bin/dxc" DAISY_DXLIB="$K/kit/sc/lib/libdxcompiler.dylib" DAISY_DXASM="$K/kit/sc/bin/dxasm" DAISY_DXBC2DXIL="$K/kit/sc/bin/dxbc2dxil" DAISY_CONV12="$K/kit/sc/bin/conv12"
if [ "$bits" = 64 ]; then
MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-13.0} DAISY_HOST=local DAISY_OUT="$B" DAISY_SYS="$K/kit/sys" "$PY" -I -B "$K/kit/tools/daisy64.py" "$f" "$exe" "$n" --top "$top" --arch "$A64" ${known:+--args "$known"} $plug $sc 2>&1 \
  | /usr/bin/awk -v lf="$B/build.log" 'BEGIN { lo["rewrite"]=12; hi["rewrite"]=50; lo["data"]=50; hi["data"]=60; lo["compile"]=60; hi["compile"]=97
          name["data"]="Copying game files"; name["compile"]="Building the Mac app" }
       $1 == "@P" { if ($2 != last) { last = $2; if ($2 in name) print "STAGE " name[$2] }
                    print "PROGRESS " int(lo[$2] + (hi[$2] - lo[$2]) * $3); fflush(); next }
       { print > lf; fflush(lf) }'
    rc=${PIPESTATUS[0]}; if [ "$rc" -gt 128 ]; then echo "the converter was stopped by signal $((rc - 128)) (out of memory, or a crash)" >> "$B/build.log"; elif [ "$rc" -ne 0 ]; then echo "the converter stopped with error code $rc" >> "$B/build.log"; fi
else   # 32-bit: the program and its libraries are rewritten and linked with the 32-bit runtime; its folder stays whole beside the app
    # the rewritten modules are kept per program (build.py reuses each one whose file and rewriter are unchanged), so
    # converting the same game again after a DAISY update rewrites only what changed; the 12 newest are kept
    O32="$K/cache/$(printf '%s|%s' "$ff" "$exe" | shasum | cut -c1-16)"; mkdir -p "$O32"; touch "$O32"
    ls -td "$K/cache"/*/ 2>/dev/null | tail -n +13 | while IFS= read -r d; do rm -rf "$d"; done
    mkdir -p "$B/data"; echo "STAGE Copying game files"; rsync -a "${f%/}/" "$B/data/" || { echo "FAILED: could not copy the program files"; exit 1; }
    # a Clickteam Fusion game's runtime and extensions are packed inside its program: out first, so they are rewritten too
    "$PY" -I -B "$K/kit/tools/clickteam.py" "$B/data/$exe" "$B/data" >> "$B/build.log" 2>&1
    echo "PROGRESS 20"; echo "STAGE Rewriting $exe"
    # a program that reads its own code (learned when it ran) is rewritten keeping every code address original
    grep -qx "\*" "$D/learn/code-read.txt" 2>/dev/null && export DAISY_ORIGINAL_CODE_PTRS=1
    MACOSX_DEPLOYMENT_TARGET=13.0 "$PY" -I -B "$K/kit/tools/build.py" "$B/data" "$O32" "$exe" --auto --arch "$ARCH" 2>&1 \
      | /usr/bin/awk -v lf="$B/build.log" '$1 == "@P" { print "PROGRESS " int(($2 == "rewrite" ? 20 : 90) + ($2 == "rewrite" ? 70 : 7) * $3); if ($2 == "compile") print "STAGE Building the Mac app"; fflush(); next }
           { print > lf; fflush(lf) }'
    rc=${PIPESTATUS[0]}; if [ "$rc" -gt 128 ]; then echo "the converter was stopped by signal $((rc - 128)) (out of memory, or a crash)" >> "$B/build.log"; elif [ "$rc" -ne 0 ]; then echo "the converter stopped with error code $rc" >> "$B/build.log"; fi
    x=$(printf '%s' "${exe%.*}" | tr 'A-Z' 'a-z')
    # $O32 is the cache kept between conversions: after a failed link it still holds the last build's program, which
    # was installed as if the build had worked (a runtime that did not compile left the old app, reported as DONE)
    if [ "$rc" -eq 0 ] && [ -x "$O32/$x" ]; then
        mkdir -p "$B/$n.app/Contents/MacOS"; cp "$O32/$x" "$B/$n.app/Contents/MacOS/$n"
        printf '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>%s</string><key>CFBundleIdentifier</key><string>daisy.%s</string><key>CFBundleName</key><string>%s</string><key>CFBundlePackageType</key><string>APPL</string><key>LSMinimumSystemVersion</key><string>13.0</string><key>NSHighResolutionCapable</key><false/></dict></plist>' "$n" "$n" "$n" > "$B/$n.app/Contents/Info.plist"
        mkdir -p "$B/$n.app/Contents/Resources"
    fi
    rm -rf "$B/o32"
fi
cp "$B/build.log" "$K/last-build.log" 2>/dev/null   # kept for a failed conversion
# the reason, not just that it failed: Python stops the rewrite with a plain sentence ("... not a 64-bit x86 program"),
# and ld names its problem without the word "error"
[ -x "$B/$n.app/Contents/MacOS/$n" ] || { { grep -E "error|Undefined|failed|cannot|not a |ld: |Error|refused|stopped by signal|stopped with error" "$B/build.log" || grep -v "^@P" "$B/build.log" | tail -3; } | head -8; echo "FAILED: the build did not make an app"; exit 1; }
# Graphics: the app gets the shader tool (Contents/Helpers) and a learn folder beside it. A Direct3D 9 shader the game
# uses for the first time is recorded there, rewritten to Metal source by the tool and compiled by the system, so no
# Metal compiler is needed and nothing has to be learned ahead of time.
mkdir -p "$B/learn/d3d9" "$B/$n.app/Contents/Helpers"; [ -d "$D/learn" ] && cp -R "$D/learn/." "$B/learn/" 2>/dev/null
# what the program wrote outside its own folder stays across a conversion: its saves (a game's "My Documents", under
# Documents and Settings) and its settings (registry.txt). A second conversion of Max Payne lost both: the folder is replaced.
[ -d "$D/Documents and Settings" ] && /usr/bin/ditto "$D/Documents and Settings" "$B/Documents and Settings"
[ -f "$D/registry.txt" ] && cp -p "$D/registry.txt" "$B/registry.txt"
clang -arch x86_64 -arch arm64 -O1 -w -DDAISY_BUILDER -o "$B/$n.app/Contents/Helpers/shtool" "$K/kit/tools/shtool.c" "$K/kit/runtime/d3d9_shader.c" "$K/kit/runtime/d3d9_ff.c" 2>>"$B/build.log" \
    || { echo "FAILED: could not build the shader tool"; exit 1; }
# Direct3D 11: the same idea. Its shader rewriter is a Python tool, so a program that uses Direct3D 11 also gets the
# interpreter (the Intel one: the converted program is Intel code) and the tool; "dxshader" runs them.
if [ "$bits" = 64 ] && grep -qail 'd3d11\.dll' "$f"/*.[eE][xX][eE] "$f"/*.[dD][lL][lL] 2>/dev/null; then
    # Python and the tool go in Resources: under Helpers the system signing tool takes the Python folder for nested code
    # and refuses to sign the app
    H11="$B/$n.app/Contents/Helpers"; X11="$B/$n.app/Contents/Resources/dx"; mkdir -p "$H11" "$X11/tools" "$X11/pe2mac"
    cp -R "$R/py/x86_64" "$X11/py" && cp "$K/kit/tools/dxone.py" "$X11/tools/" && cp "$K/kit/pe2mac/dxbc.py" "$X11/pe2mac/" || { echo "FAILED: could not add the Direct3D 11 shader tool"; exit 1; }
    printf '#!/bin/sh\nPATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH\nd="${0%%/*}/../Resources/dx"\nPYTHONDONTWRITEBYTECODE=1 exec "$d/py/bin/python3" -I -B "$d/tools/dxone.py" "$@"\n' > "$H11/dxshader"; chmod 755 "$H11/dxshader"    # a program that compiles HLSL while it runs (D3DCompile; OBS builds every effect this way) gets the vkd3d-shader
    # compiler (LGPL-2.1, from the Wine project, unmodified; its licence goes with it)
    if grep -qail 'd3dcompiler' "$f"/*.[eE][xX][eE] "$f"/*.[dD][lL][lL] 2>/dev/null; then
        cp "$R/bin/hlslc" "$H11/hlslc" && chmod 755 "$H11/hlslc" && cp "$R/bin/hlslc-LICENSE.txt" "$X11/hlslc-LICENSE.txt" \
            || { echo "FAILED: could not add the HLSL compiler"; exit 1; }
    fi
fi
# Direct3D 12: the app carries Apple's shader converter (conv12 and its library), so a shader the program creates for the
# first time is converted then (w64/d3d12.h conv12_now) instead of after a learning run and a second conversion
if [ "$bits" = 64 ] && grep -qail 'd3d12\.dll' "$f"/*.[eE][xX][eE] "$f"/*.[dD][lL][lL] 2>/dev/null; then
    H12="$B/$n.app/Contents/Helpers"; F12="$B/$n.app/Contents/Frameworks"; mkdir -p "$H12" "$F12"
    cp "$K/kit/sc/bin/conv12" "$H12/conv12" && cp "$K/kit/sc/lib/libmetalirconverter.dylib" "$F12/" \
        && install_name_tool -add_rpath @executable_path/../Frameworks "$H12/conv12" 2>/dev/null \
        && codesign -s - -f "$H12/conv12" >/dev/null 2>&1 && codesign -s - -f "$F12/libmetalirconverter.dylib" >/dev/null 2>&1 \
        || { echo "FAILED: could not add the Direct3D 12 shader converter"; exit 1; }
fi
echo "PROGRESS 99"
echo "STAGE Finishing"
rm -rf "$B"/{src,bin,bin.dSYM,obj,Resources,build.log} "$K/kit/build" "$W"; rm -rf "$D"; mkdir -p "$OUT"; mv "$B" "$D"; chmod 755 "$D"
cd "$D" || exit 1
[ "$n" = "$t" ] || mv "$n.app" "$t.app"
/usr/libexec/PlistBuddy -c "Set :CFBundleName $t" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# App Nap stretched the timers of a program whose window was covered (Audacity sat on its splash screen for
# minutes, each start-up sleep taking seconds): a converted program keeps its timing in the background, as on Windows
/usr/libexec/PlistBuddy -c "Add :LSAppNapIsDisabled bool true" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# plain http:// is allowed, as it is on Windows and on the Macs these old apps came from (App Transport Security
# refused TrackMania's master server, http://nations.trackmaniaforever.com, so the game said it was not online)
/usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity dict" -c "Add :NSAppTransportSecurity:NSAllowsArbitraryLoads bool true" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# a 32-bit program's start-up arguments (a 64-bit one has them built in): the app's environment carries them
[ "$bits" = 32 ] && [ -n "$known" ] && /usr/libexec/PlistBuddy -c "Add :LSEnvironment dict" -c "Add :LSEnvironment:W64_ARGS string $known" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# a 32-bit program's arguments for when Option is held as it opens (tools/known.json "<exe>#option"), as W64_OPTION_ARGS
opt=$("$PY" -I -B -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2].lower() + "#option", ""))' "$K/kit/tools/known.json" "$exe" 2>/dev/null)
[ "$bits" = 32 ] && [ -n "$opt" ] && /usr/libexec/PlistBuddy -c "Add :LSEnvironment dict" -c "Add :LSEnvironment:W64_OPTION_ARGS string $opt" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# extra keys a known game is played with (tools/known.json "<exe>#keys"), read by the window layer as DAISY_KEYS
keys=$("$PY" -I -B -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2].lower() + "#keys", ""))' "$K/kit/tools/known.json" "$exe" 2>/dev/null)
[ -n "$keys" ] && /usr/libexec/PlistBuddy -c "Add :LSEnvironment dict" -c "Add :LSEnvironment:DAISY_KEYS string $keys" "$t.app/Contents/Info.plist" >/dev/null 2>&1
# the program's own icon, from the .exe's resources; DAISY's only when it has none
# an installer or archive was unpacked in $W, gone by now: its program is among the files moved to $D/data (Road Rash
# got DAISY's icon: exeicon.py was given an empty path)
ep="$f/$exe"; [ -f "$ep" ] || ep=$(find "$f" "$D/data" -iname "$(basename "$exe")" 2>/dev/null | head -1)
"$PY" -I -B "$K/kit/tools/exeicon.py" "$ep" "$t.app/Contents/Resources/AppIcon.icns" 2>>"$D/build-icon.log" || cp "$R/daisy.icns" "$t.app/Contents/Resources/AppIcon.icns" 2>/dev/null
[ -f "$t.app/Contents/Resources/AppIcon.icns" ] && /usr/libexec/PlistBuddy -c 'Add :CFBundleIconFile string AppIcon' "$t.app/Contents/Info.plist" >/dev/null 2>&1
strip -S "$t.app/Contents/MacOS/"* 2>/dev/null; install_app "$t" "$D"

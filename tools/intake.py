#!/usr/bin/env python3
"""intake.py <installer, archive or folder> <output folder>: unpack a game the user owns and pick its program.
Prints one JSON line: {folder, exe, bits, top, engine}. Folders may be a Steam download (steamapps/common/<game>)."""
import sys; sys.dont_write_bytecode = True   # no .pyc cache: it records the folder the tools ran from
import sys, os, re, subprocess, json, glob, struct, shutil
src, out = sys.argv[1], sys.argv[2]; SKIP = ('unins', 'crash', 'redist', 'setup', 'vcredist', 'dxsetup', 'prereq', 'dotnet', 'launcher', 'config', 'updater', 'server', 'editor', 'helper', 'touchup', 'start_protected_game', 'easyanticheat', 'eac_', 'battleye', 'beservice', '_be.exe')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import anticheat
def inno_head(g, n=32 << 20):
    try:
        with open(g, 'rb') as h: return b'Inno Setup Setup Data' in h.read(n)
    except OSError: return False
def unpack(f, d, depth=0):
    os.makedirs(d, exist_ok=True); head = open(f, 'rb').read(4 << 20)
    if b'Inno Setup' in open(f, 'rb').read():
        r = subprocess.run([sys.executable, '-I', '-B', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'inno.py'), f, d], capture_output=True, text=True)
        if not r.returncode: return
        # not one after all: a self-extracting archive that stores an Inno installer uncompressed also holds the
        # text (TrackMania Nations Forever), so the general unpackers below get their turn
        inno_err = (r.stderr or r.stdout).strip()[-300:]
    else: inno_err = ''
    for c in [['7zz', 'x', '-y', '-o' + d, f], ['/usr/bin/tar', '-xf', f, '-C', d], ['unshield', '-d', d, 'x', f]]:
        if not shutil.which(c[0]): continue
        shutil.rmtree(d); os.makedirs(d)
        if subprocess.run(c, capture_output=True).returncode == 0 and os.listdir(d): break
    else: sys.exit(inno_err or 'cannot unpack ' + f)
    if depth < 2:   # an archive or a first-stage installer may hold the real one
        for g in glob.glob(d + '/**/*', recursive=True):
            if g.lower().endswith(('.msi', '.cab', '.7z', '.zip', '.rar')) and os.path.getsize(g) > 20e6 and not exes(d): unpack(g, g + '_x', depth + 1)
            # a self-extracting archive around an Inno Setup installer (TrackMania Nations Forever): the inner
            # installer is skipped as a setup program, so it is unpacked here instead of being run
            # The marker sits in the setup data right after the small loader program, so the head of the file is
            # read, whatever its size: TMNF's inner installer is far larger than the 64 MB this used to stop at, so
            # it was never unpacked and the outer setup program was converted and run instead
            elif g.lower().endswith('.exe') and inno_head(g): unpack(g, g + '_x', depth + 1)
def ci(p):   # a pattern whose extension matches in any case: glob is case-sensitive, and 1990s games ship ROADRASH.EXE
    h, _, x = p.rpartition('.'); return h + '.' + ''.join('[%s%s]' % (c.lower(), c.upper()) if c.isalpha() else c for c in x)
def pe(f):
    try:
        with open(f, 'rb') as h: b = h.read(4096)
        o = struct.unpack_from('<I', b, 60)[0]; return {0x8664: 64, 0x14c: 32}.get(struct.unpack_from('<H', b, o + 4)[0]) if b[:2] == b'MZ' and b[o:o+4] == b'PE\0\0' else None
    except Exception: return None
# a game's own tools, shipped beside it (Valve's map compilers outweigh portal2.exe and were picked as the game)
TOOLS = {'vbsp', 'vvis', 'vrad', 'hlmv', 'hammer', 'hammerplusplus', 'studiomdl', 'vtex', 'vpk', 'bspzip', 'captioncompiler',
         'shadercompile', 'height2normal', 'motionmapper', 'qc_eyes', 'dmxconvert', 'dmxedit', 'glview', 'demoinfo', 'vbspinfo',
         'mksheet', 'normal2ssbump', 'splitskybox', 'vtf2tga', 'tgadiff', 'vice', 'unrealcef', 'crashreportclient', 'ue4prereqsetup_x64',
         'addoninstaller', 'elementviewer', 'makescenesimage', 'hlfaceposer', 'srcds', 'srcds_console', 'vmpi_service', 'vmpi_transfer', 'captioncompiler'}
def gui(f):
    """a windowed program (subsystem 2) outranks a console one beside it: Xash3D's model tool mdldec.exe is bigger
    than the game and was picked"""
    try:
        with open(f, 'rb') as h: d = h.read(4096)
        o = struct.unpack_from('<I', d, 0x3c)[0]; return struct.unpack_from('<H', d, o + 24 + 68)[0] == 2
    except Exception: return False
def norm(s): return re.sub(r'[^a-z0-9]', '', s.lower())
def exes(d):
    r = []; root = norm(os.path.basename(os.path.normpath(d)))
    for g in glob.glob(ci(d + '/**/*.exe'), recursive=True):
        n = os.path.basename(g).lower(); b = pe(g)
        if not b or any(k in n for k in SKIP) or n[:-4] in TOOLS: continue
        # installers of Windows parts that Steam and other stores keep beside a game (.NET, Visual C++, DirectX)
        if re.search(r'(^|/)(_commonredist|commonredist|redist|redistributables?|_redist|directx|dotnet|vcredist|prereq[a-z]*)(/|$)', os.path.relpath(os.path.dirname(g), d).lower().replace(os.sep, '/')) \
                or re.match(r'(ndp\d|vc_?redist|dxsetup|dotnetfx|oalinst|physx|xnafx|dxwebsetup)', n): continue
        s = os.path.getsize(g); q = os.path.dirname(g); dat = glob.glob(glob.escape(g[:-4]) + '_Data')
        # the program named after the game's folder is the game, even when a tool beside it is bigger
        src = os.path.isfile(os.path.join(os.path.dirname(g), 'bin', 'engine.dll'))   # a Source engine game: its launcher sits above bin\\engine.dll
        r.append((s + (1 << 39 if gui(g) else 0) + (1 << 40 if dat or 'shipping' in n else 0) + (1 << 41 if root and norm(n[:-4]) == root else 0) + (1 << 42 if src else 0) + (b == 64) * (1 << 20), g, b))
    return sorted(r, reverse=True)
def sections(f):
    try:
        with open(f, 'rb') as h: b = h.read(4096)
        o = struct.unpack_from('<I', b, 60)[0]; n, opt = struct.unpack_from('<H', b, o + 6)[0], struct.unpack_from('<H', b, o + 20)[0]
        return [b[o + 24 + opt + 40 * i:o + 32 + opt + 40 * i].rstrip(b'\0').decode('latin-1').lower() for i in range(n)]
    except Exception: return []
pick = None
if os.path.isdir(src): out = src
else:
    try: unpack(src, out)
    except SystemExit: pass
    if not exes(out) and pe(src):   # a game's own program dropped by itself (not an installer or archive): its folder is the game
        f0 = os.path.dirname(os.path.abspath(src)); home = os.path.expanduser('~')
        if f0 in ('/', home) or f0 in [os.path.join(home, x) for x in ('Downloads', 'Desktop', 'Documents')]:
            sys.exit("drop the game's whole folder, not only its program")
        out, pick = f0, os.path.abspath(src)
e = exes(out)
if pick: e = [x for x in e if x[1] == pick] or [(0, pick, pe(pick))]
if not e: sys.exit('no Windows program found')
if '.bind' in sections(e[0][1]): sys.exit("the game's program is locked by Steam's DRM (SteamStub), which DAISY cannot rewrite")
_, g, b = e[0]; f = os.path.dirname(g); top = f; eng = ''
def clr(x):   # a .NET assembly: its PE has a CLR runtime header (data directory 14)
    try:
        with open(x, 'rb') as h: d = h.read(4096)
        o = struct.unpack_from('<I', d, 0x3c)[0] + 24; dd = o + (112 if struct.unpack_from('<H', d, o)[0] == 0x20b else 96)
        return struct.unpack_from('<I', d, dd + 14 * 8)[0] != 0
    except Exception: return False
# .NET and Unity Mono programs compile their code while running (a JIT); DAISY rewrites code ahead of time, so the app
# it made started and did nothing (HandBrake). Say so instead.
def netbundle(x):   # a single-file .NET app: the apphost carries the bundle marker (SHA-256 of ".net core bundle")
    try:
        with open(x, 'rb') as h: return bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae') in h.read(8 << 20)
    except Exception: return False
if clr(g) or os.path.exists(os.path.splitext(g)[0] + '.runtimeconfig.json') or os.path.exists(f + '/hostfxr.dll') \
        or clr(os.path.splitext(g)[0] + '.dll') or netbundle(g):
    sys.exit(f'{os.path.basename(g)} is a .NET program, which makes its code while it runs; DAISY cannot rewrite it ahead of time')
if os.path.exists(f + '/UnityPlayer.dll') and not os.path.exists(f + '/GameAssembly.dll') and os.path.isdir(f + '/MonoBleedingEdge'):
    sys.exit(f'{os.path.basename(g)} is a Unity Mono game, which makes its code while it runs; DAISY cannot rewrite it ahead of time')
# A 32-bit program its own launcher script starts from a sub-folder (AssaultCube's assaultcube.bat at the top runs
# "bin_win32\\ac_client.exe"): the game runs from the script's folder and reads its data from there ("could not find
# core textures ... run AssaultCube from the parent of the bin directory"). That folder becomes the game's, so its
# data comes along and is the working folder; build.py finds the program below it by name.
if b == 32:
    for bat in sorted(glob.glob(ci(out + '/*.bat')) + glob.glob(ci(out + '/*.cmd')) + glob.glob(ci(out + '/*/*.bat')) + glob.glob(ci(out + '/*/*.cmd'))):
        r0 = os.path.dirname(bat); rel = os.path.relpath(g, r0)
        if rel.startswith('..') or os.sep not in rel: continue
        try: txt = open(bat, 'rb').read(65536).decode('latin-1').lower().replace('/', '\\')
        except OSError: continue
        if rel.lower().replace(os.sep, '\\') in txt: f = top = r0; break
if f.replace('\\', '/').endswith('Binaries/Win64'): top = os.path.dirname(os.path.dirname(os.path.dirname(f))); eng = 'Unreal'
elif os.path.exists(f + '/UnityPlayer.dll'): eng = 'Unity IL2CPP' if os.path.exists(f + '/GameAssembly.dll') else 'Unity Mono (makes code while running: not supported)'
# DirectX helper libraries (D3DX, D3DCompiler, XInput, X3DAudio, XAudio2, XACT) are not part of Windows: a game's
# installer carries Microsoft's redistributable cabinets and runs DXSETUP, which DAISY skips. A library the program
# imports that is missing beside it is taken out of the game's own cabinet for its CPU (TrackMania Nations Forever:
# d3dx9_30.dll from Apr2006_d3dx9_30_x86.cab; without it its shaders and textures never loaded), and is then
# rewritten like any library the game ships.
def pe_imports(x):
    try:
        with open(x, 'rb') as h: d = h.read()
        pe = struct.unpack_from('<I', d, 0x3c)[0]; o = pe + 24; is64 = struct.unpack_from('<H', d, o)[0] == 0x20b
        rva = struct.unpack_from('<I', d, o + (112 if is64 else 96) + 8)[0]
        n = struct.unpack_from('<H', d, pe + 6)[0]; so = o + struct.unpack_from('<H', d, pe + 20)[0]
        secs = [struct.unpack_from('<IIII', d, so + 40 * i + 8) for i in range(n)]
        def off(r): return next((r - va + ro for vs, va, rs, ro in secs if va <= r < va + max(vs, rs)), None)
        out, p = [], off(rva)
        while p is not None and p + 20 <= len(d):
            nm = struct.unpack_from('<I', d, p + 12)[0]
            if not nm or off(nm) is None: break
            out.append(d[off(nm):d.index(b'\0', off(nm))].decode('latin-1').lower()); p += 20
        return out
    except Exception: return []
DXRE = re.compile(r'(d3dx9_\d+|d3dx10_\d+|d3dx11_\d+|d3dcompiler_\d+|xinput1_\d|x3daudio1_\d|xaudio2_\d|xactengine\d_\d)\.dll$')
have = {x.lower() for x in os.listdir(f)}
want = {d for x in [g] + glob.glob(ci(f + '/*.dll')) for d in pe_imports(x) if DXRE.match(d) and d not in have}
if want and shutil.which('7zz'):
    cpu = 'x86' if b == 32 else 'x64'
    cabs = [c for c in glob.glob(ci(out + '/**/*.cab'), recursive=True) if c.lower().endswith('_' + cpu + '.cab')]
    for d in sorted(want):
        for c in cabs:
            if d[:-4] in os.path.basename(c).lower() and subprocess.run(['7zz', 'e', '-y', '-ssc-', '-o' + f, c, d], capture_output=True).returncode == 0 \
                    and os.path.exists(os.path.join(f, d)):
                print(f'intake: {d} taken from the game\'s {os.path.basename(c)}', file=sys.stderr); break
print(json.dumps(dict(folder=f, exe=os.path.basename(g), bits=b, top=top, engine=eng, anticheat=anticheat.found(top), offline=bool(anticheat.found(top)))))

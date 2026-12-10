# Rewrite a program's PE modules and link them with the runtime into one native macOS executable.
#   build.py <gamedir> <outdir> <exe> <dll> ...
#   build.py <gamedir> <outdir> <plugin.dll> --auto --plugin   a VST 2 plug-in DLL: the helper a converted plug-in's
#                                                              shim starts (runtime/plughost.c), with the window layer
import os, re, subprocess, sys
from concurrent.futures import ProcessPoolExecutor
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CC = ['clang', '-target', 'x86_64-apple-macos13']
CC_A64 = ['clang', '-target', 'arm64-apple-macos13']

import functools


@functools.lru_cache(maxsize=8)
def lib_index(gamedir):
    """the program's libraries by file name: its own folder first, then folders below it (a Source engine game keeps
    launcher.dll, engine.dll and the rest in bin\\ and its game code in <mod>\\bin\\, and loads them by path; the
    runtime finds a converted library by its file name). The nearest copy of a name wins."""
    idx = {}
    for root, dirs, files in os.walk(gamedir):
        depth = os.path.relpath(root, gamedir).count(os.sep) + (root != gamedir)
        if depth >= 3: dirs[:] = []; continue
        dirs[:] = sorted(d for d in dirs if d.lower() not in ('x64', 'linux64', 'osx64', '_commonredist', 'redist', 'sdk'))
        for f in sorted(files):
            if f.lower().endswith(('.dll', '.exe', '.mfx')) and (f.lower() not in idx or idx[f.lower()][0] > depth):
                idx[f.lower()] = (depth, os.path.join(root, f))
    return {k: v[1] for k, v in idx.items()}


def find(gamedir, name):
    p = lib_index(gamedir).get(name.lower())
    if p: return p
    raise SystemExit(f'{name} not in {gamedir}')

def prefix(name): return 'm_' + re.sub(r'[^a-z0-9]', '_', name.lower())

def objpath(job):
    """the object a module job produces: <out>.o for x86-64, <out>.a64.o for arm64"""
    return job[3] + ('.a64.o' if len(job) > 4 and job[4] == 'arm64' else '.o')

def one_a64(job):
    """arm64: lift the module to C (pe2mac/lift_a64.py), compile the shards, and combine them into one object"""
    path, pfx, base, out, _ = job
    o, d = out + '.a64.o', out + '.a64'
    lf = os.path.join(HERE, 'pe2mac', 'lift_a64.py')
    newest = max(os.path.getmtime(lf), os.path.getmtime(os.path.join(HERE, 'pe2mac', 'rewrite.py')),
                 os.path.getmtime(os.path.join(HERE, 'runtime', 'arm64', 'x86cpu.h')), os.path.getmtime(path))
    if os.path.exists(o) and os.path.exists(d + '.base') and open(d + '.base').read() == hex(base) and os.path.getmtime(o) > newest:
        return f'{os.path.basename(path)}: up to date (arm64)'
    if os.path.exists(o): os.remove(o)          # a stale object from an older lift must not be linked
    r = subprocess.run([sys.executable, '-I', '-B', lf, path, pfx, d, '--base', hex(base)], capture_output=True, text=True)
    if r.returncode:
        return f'LIFT FAILED {path}\n{r.stderr[-3000:]}'
    cs = sorted(os.path.join(d, f) for f in os.listdir(d) if f.startswith(pfx + '_') and f.endswith('.c'))
    objs = []
    for c in cs:
        k = subprocess.run(CC_A64 + ['-O2', '-w', '-fno-strict-aliasing', '-I', os.path.join(HERE, 'runtime', 'arm64'), '-I', os.path.join(HERE, 'runtime'), '-I', d, '-c', c, '-o', c[:-2] + '.o'],
                           capture_output=True, text=True)
        if k.returncode:
            return f'COMPILE FAILED {c}\n{k.stderr[:3000]}'
        objs.append(c[:-2] + '.o')
    k = subprocess.run(CC_A64 + ['-r', '-nostdlib', '-o', o] + objs, capture_output=True, text=True)
    if k.returncode:
        return f'COMBINE FAILED {path}\n{k.stderr[:3000]}'
    open(d + '.base', 'w').write(hex(base))
    return r.stdout.strip()

def one(job):
    if len(job) > 4 and job[4] == 'arm64':
        return one_a64(job)
    path, pfx, base, out = job[:4]
    s = out + '.s'
    rw = os.path.join(HERE, 'pe2mac', 'rewrite.py')
    if os.path.exists(out + '.o') and os.path.exists(out + '.base') and open(out + '.base').read() == hex(base) + os.environ.get('DAISY_ORIGINAL_CODE_PTRS', '') \
            and os.path.getmtime(out + '.o') > max(os.path.getmtime(rw), os.path.getmtime(path)):
        return f'{os.path.basename(path)}: up to date'
    r = subprocess.run([sys.executable, '-I', '-B', os.path.join(HERE, 'pe2mac', 'rewrite.py'), path, pfx, s, '--base', hex(base)],
                       capture_output=True, text=True)
    if r.returncode:
        if os.path.exists(out + '.o'): os.remove(out + '.o')   # a stale object from an older rewrite must not be linked
        return f'REWRITE FAILED {path}\n{r.stderr}'
    c = subprocess.run(CC + ['-c', s, '-o', out + '.o'], capture_output=True, text=True)
    if c.returncode:
        if os.path.exists(out + '.o'): os.remove(out + '.o')
        return f'ASSEMBLE FAILED {path}\n{c.stderr[:3000]}'
    open(out + '.base', 'w').write(hex(base) + os.environ.get('DAISY_ORIGINAL_CODE_PTRS', ''))
    return r.stdout.strip()

def auto_modules(gamedir, exe):
    """The program's own libraries: those its modules import, and those named in a module's bytes (loaded by name while
    running). Returns (needed, optional): a library that is only named may fail to rewrite without stopping the build."""
    sys.path.insert(0, HERE); from pe2mac.rewrite import PE
    import struct
    # .mfx = a Clickteam Fusion extension, a DLL by another name (tools/clickteam.py takes them out of the program)
    idx = lib_index(gamedir)
    try: packed = [l.strip().lower() for l in open(os.path.join(gamedir, '.daisy-packed')) if l.strip()]
    except OSError: packed = []
    def is32(p):
        b = open(p, 'rb').read(4096)
        try: return b[:2] == b'MZ' and struct.unpack_from('<H', b, struct.unpack_from('<I', b, 0x3c)[0] + 4)[0] == 0x14c
        except struct.error: return False
    def imports(p):
        pe = PE(p); out = []; rva = pe.dirs[1][0]
        while rva:
            _, _, _, nm, _ = struct.unpack_from('<IIIII', pe.b, pe.off(rva)); rva += 20
            if not nm: break
            out.append(pe.b[pe.off(nm):].split(b'\0')[0].decode('latin1').lower())
        return out
    need, opt, q = [], [], [exe.lower()]; seen = set(q) | {'steamclient.dll', 'steamclient64.dll'}   # Steam's client is the bridge (steam32.c), never the game's copy
    while q:
        k = q.pop(0); raw = open(idx[k], 'rb').read().lower()
        for d in imports(idx[k]):
            if d in idx and d not in seen and d != 'dbghelp.dll' and is32(idx[d]): seen.add(d); need.append(d); q.append(d)
        for d in sorted(idx):
            if d.endswith('.dll') and d not in seen and d != 'dbghelp.dll' and is32(idx[d]) and (d.encode() in raw or d.encode('utf-16le') in raw or d[:-4].encode() + b'\0' in raw):
                seen.add(d); opt.append(d); q.append(d)
    for d in packed:     # loaded by a path the program makes while running: named nowhere in its bytes
        if d in idx and d not in seen and d.endswith(('.dll', '.mfx')) and is32(idx[d]): seen.add(d); opt.append(d)
    # a library beside one the program uses is converted too: engines build plug-in names while running
    # ("stdshader_" + the Direct3D level), so Alien Swarm never found stdshader_dx9.dll and drew nothing
    dirs = {os.path.dirname(idx[k]) for k in seen if k in idx}
    for d in sorted(idx):
        if d.endswith('.dll') and d not in seen and d != 'dbghelp.dll' and os.path.dirname(idx[d]) in dirs and is32(idx[d]):
            seen.add(d); opt.append(d)
    # A plug-in links against the program's own library and is found by scanning a folder while running (VLC:
    # 365 plugins\<kind>\lib*_plugin.dll import libvlccore.dll; none was converted and VLC said "no plugins were
    # found"). A library importing one the program uses is converted with its own imports. Runtime libraries
    # (C runtime, compiler support) do not count: every DLL in the folder imports those.
    def ownlib(k):
        return not (k.startswith(('msvc', 'vcruntime', 'ucrtbase', 'api-ms-', 'libgcc', 'libstdc++', 'libwinpthread', 'concrt', 'vcomp'))
                    or k in VC32)
    grew = True; plugins = set()
    while grew:
        grew = False
        own = {k for k in seen if ownlib(k)}
        for d in sorted(idx):
            if d.endswith('.dll') and d not in seen and d != 'dbghelp.dll' and is32(idx[d]) and own & set(imports(idx[d])):
                seen.add(d); opt.append(d); grew = True
                for e in imports(idx[d]):
                    if e in idx and e not in seen and e != 'dbghelp.dll' and is32(idx[e]): seen.add(e); opt.append(e)
                plugins.add(d)
    # a plug-in so small it imports nothing of the program's (VLC's dummy outputs and mixers get the core's functions
    # handed to them) still exports the entry points its kind shares: those names find the rest of the kind
    if plugins:
        sys.path.insert(0, HERE); from pe2mac.rewrite import PE
        def exps(k):
            try: return {n for n in PE(idx[k]).exports if isinstance(n, str) and not n.startswith('Dll')}
            except Exception: return set()
        common = set.intersection(*[exps(k) for k in sorted(plugins)[:8]])
        if common:
            for d in sorted(idx):
                if d.endswith('.dll') and d not in seen and is32(idx[d]) and common <= exps(d): seen.add(d); opt.append(d)
    return need, opt

def os_imports(paths):
    """{dll: set(names)} the given modules import by name"""
    sys.path.insert(0, HERE); from pe2mac.rewrite import PE
    import struct
    out = {}
    for p in paths:
        pe = PE(p); rva = pe.dirs[1][0]
        while rva:
            oft, _, _, nm, ft = struct.unpack_from('<IIIII', pe.b, pe.off(rva)); rva += 20
            if not nm: break
            dll = pe.b[pe.off(nm):].split(b'\0')[0].decode('latin1').lower(); t = oft or ft
            while True:
                e = pe.u32(t); t += 4
                if not e: break
                if not e & 0x80000000: out.setdefault(dll, set()).add(pe.b[pe.off(e) + 2:].split(b'\0')[0].decode('latin1'))
    return out

def gui_mode(paths):
    """A program with a real window interface (common controls, common dialogs, or many window and drawing functions
    the classic game runtime does not have) is built with the full 32-bit window layer (runtime/gui32*.m). Games keep
    the classic runtime (runtime/user32.m). DAISY_GUI32=1/0 forces the choice."""
    f = os.environ.get('DAISY_GUI32')
    if f in ('0', '1'): return f == '1', 'forced by DAISY_GUI32'
    imp = os_imports(paths)
    if 'comctl32.dll' in imp or 'comdlg32.dll' in imp: return True, 'imports common controls or dialogs'
    rt = os.path.join(HERE, 'runtime'); have = set()
    for fn, dll in (('user32.m', 'user32'), ('client_misc.c', 'gdi32')):
        for m in re.finditer(r'^\s*(?:NATIVE|CDECL)\(' + dll + r', *([A-Za-z0-9_]+)', open(os.path.join(rt, fn)).read(), re.M): have.add((dll + '.dll', m.group(1)))
    lack = sorted(n for d in ('user32.dll', 'gdi32.dll') for n in imp.get(d, ()) if (d, n) not in have)
    if len(lack) >= 8: return True, f'{len(lack)} window or drawing functions the game runtime lacks'
    return False, (f'game runtime ({len(lack)} lacking: ' + ' '.join(lack) + ')') if lack else 'game runtime'

def steam_ok(jobs):
    """a Steam game gets the bridge; its tables are made on this Mac from Valve's own download (tools/steam_sdk.py)"""
    if not any(os.path.basename(j[0]).lower() == 'steam_api.dll' for j in jobs): return False
    r = subprocess.run([sys.executable, '-I', '-B', '-B', os.path.join(HERE, 'tools', 'steam_sdk.py'), HERE], capture_output=True, text=True)
    print('steam bridge:', (r.stdout.strip() or r.stderr.strip() or 'FAILED: no answer').splitlines()[-1])
    return r.returncode == 0


# libraries the 32-bit window layer implements (w64/*.m in DAISY_W32 mode); their argument sizes go in every build
WINDOW_LAYER_DLLS = ('user32', 'gdi32', 'imm32', 'comctl32', 'comdlg32', 'shell32', 'uxtheme', 'dwmapi', 'gdiplus')
VC32 = ('vcruntime140.dll', 'msvcp140.dll', 'msvcp140_1.dll', 'msvcp140_2.dll', 'msvcp140_atomic_wait.dll',
        'msvcp140_codecvt_ids.dll', 'concrt140.dll', 'vcomp140.dll', 'vcruntime140_threads.dll')

def crt_family(d):
    d = d.lower().split('.')[0]
    return d.startswith(('api-ms-win-crt-', 'ucrtbase', 'vcruntime')) or re.fullmatch(r'msvcr(t|\d*)d?', d) is not None

def add_vc32(gamedir):
    """Microsoft's x86 Visual C++ runtime (kit/sys32) for a program that uses it without shipping it: the C runtime
    itself is runtime/crt32.c, but C++ exceptions, RTTI and the C++ library come from these DLLs, rewritten with the
    program. Returns the ones added."""
    src = os.environ.get('DAISY_SYS32') or os.path.join(HERE, 'sys32')
    if not os.path.isdir(src): return []
    sys.path.insert(0, HERE); from pe2mac.rewrite import PE
    import struct
    def imports(p):
        try: pe = PE(p)
        except Exception: return []
        out = []; rva = pe.dirs[1][0]
        while rva:
            _, _, _, nm, _ = struct.unpack_from('<IIIII', pe.b, pe.off(rva)); rva += 20
            if not nm: break
            out.append(pe.b[pe.off(nm):].split(b'\0')[0].decode('latin1').lower())
        return out
    idx = lib_index(gamedir); want, crt = set(), False
    for p in idx.values():
        b = open(p, 'rb').read(4096)
        try:
            if b[:2] != b'MZ' or struct.unpack_from('<H', b, struct.unpack_from('<I', b, 0x3c)[0] + 4)[0] != 0x14c: continue
        except struct.error: continue
        for d in imports(p):
            # a plain msvcrt.dll the game ships serves only what runtime/crt32.c lacks (its C++ half: RTTI, exceptions,
            # runtime/loader.c find_reg); vcruntime140 is added all the same, as when it is absent (Max Payne ships
            # the 1999 MSVCRT.DLL)
            if d in idx and d != 'msvcrt.dll': continue
            if d in VC32: want.add(d)
            elif crt_family(d): crt = True
    if crt or want: want.add('vcruntime140.dll')
    added, q = [], sorted(want)
    while q:
        d = q.pop(0)
        if d in idx or d in added or not os.path.exists(os.path.join(src, d)): continue
        dst = os.path.join(gamedir, d); subprocess.run(['/bin/cp', os.path.join(src, d), dst], check=True); added.append(d)
        q += [x for x in imports(dst) if x in VC32]
    if added: lib_index.cache_clear(); print('added the Visual C++ runtime:', ' '.join(added))
    return added

def main():
    plugin = '--plugin' in sys.argv
    # --arch x86_64 (the default), arm64 (lifted to native Apple silicon code), or universal (both, in one binary)
    argv, arch = list(sys.argv), os.environ.get('DAISY_ARCH', 'x86_64')
    if '--arch' in argv:
        k = argv.index('--arch'); arch = argv[k + 1]; del argv[k:k + 2]
    if arch not in ('x86_64', 'arm64', 'universal'): raise SystemExit(f'--arch {arch}: want x86_64, arm64 or universal')
    archs = ['x86_64', 'arm64'] if arch == 'universal' else [arch]
    gamedir, outdir, exe, dlls = argv[1], argv[2], argv[3], [a for a in argv[4:] if a != '--plugin']
    os.makedirs(outdir, exist_ok=True); optional = set()
    if dlls == ['--auto']:
        vc = add_vc32(gamedir)
        need, opt = auto_modules(gamedir, exe); need += [d for d in vc if d not in need and d not in opt]; dlls = need + opt; optional = {prefix(d) for d in opt}
        print('modules:', ' '.join(dlls))
    jobs, regs, base = [], [], 0x01000000
    for name in [exe] + dlls:
        path = find(gamedir, name)
        import struct
        b = open(path, 'rb').read(4096); pe = struct.unpack_from('<I', b, 0x3c)[0]
        size = struct.unpack_from('<I', b, pe + 24 + 56)[0]
        if name == exe:
            mb = struct.unpack_from('<I', b, pe + 24 + 28)[0]; exe_lo, exe_hi = mb, mb + size
        else:
            # libraries go one after another but never inside the program's own range: a 25 MB program at 0x400000
            # reaches past 0x01000000, and a library placed there was overwritten by the program's tables
            if base < exe_hi and base + size > exe_lo: base = (exe_hi + 0xffff) & ~0xffff
            mb = base; base = (base + size + 0xffff) & ~0xffff
        jobs.append((path, prefix(name), mb, os.path.join(outdir, prefix(name))))
        regs.append((os.path.basename(path), prefix(name), size, os.path.relpath(path, gamedir).replace(os.sep, '/')))
    if base > 0x1f000000: raise SystemExit('modules do not fit below 0x1f000000')
    # Each rewriter holds about 400 bytes of memory per byte of the module it rewrites (measured: a 16.6 MB program
    # peaked at 6.5 GB). One worker per core on a big game used more memory than the Mac has and froze it, so the
    # workers together are kept under half the Mac's memory, and the biggest module may run alone.
    try: mem = int(subprocess.run(['/usr/sbin/sysctl', '-n', 'hw.memsize'], capture_output=True, text=True).stdout)
    except ValueError: mem = 8 << 30
    sizes = sorted((os.path.getsize(j[0]) for j in jobs), reverse=True) or [0]
    budget, used, workers = mem // 2, 0, 0
    for sz in sizes:
        if workers and used + 400 * sz > budget: break
        used += 400 * sz; workers += 1
    workers = max(1, min(workers, os.cpu_count() or 6))
    print(f'rewriting with {workers} at a time (memory {mem >> 30} GB, largest module {sizes[0] >> 20} MB)')
    with ProcessPoolExecutor(max_workers=workers) as ex:
        done = 0; tot = sum(os.path.getsize(j[0]) for j in jobs)
        ajobs = [j + (a,) for a in archs for j in jobs]
        for j, r in zip(ajobs, ex.map(one, ajobs)):
            print(r); done += os.path.getsize(j[0]) / len(archs); print('@P rewrite %.4f' % (done / tot), flush=True)
    # a rewrite the system killed among the parallel ones (Reactive Drop's 12 MB client.dll died with no message
    # beside nine others, and rewrote alone in 69 s) gets one more try by itself before it counts as failed
    for j in [j for j in ajobs if not os.path.exists(objpath(j))]:
        print('retrying alone:', os.path.basename(j[0]), flush=True); print(one(j), flush=True)
    bad = [j for j in jobs if not all(os.path.exists(objpath(j + (a,))) for a in archs)]
    if any(j[1] not in optional for j in bad): raise SystemExit('a needed module was not rewritten: ' + ' '.join(os.path.basename(j[0]) for j in bad if j[1] not in optional))
    for j in bad: print('left out (did not rewrite):', os.path.basename(j[0]))
    jobs = [j for j in jobs if j not in bad]; regs = [r for r in regs if r[1] not in {j[1] for j in bad}]
    with open(os.path.join(outdir, 'modules.c'), 'w') as f:
        f.write('#include "pe2.h"\n')
        for _, p, _s, _r in regs: f.write(f'extern const pe2_moddesc {p}_mod;\n')
        f.write('const pe2_modreg pe2_modules[] = {\n')
        for n, p, sz, rel in regs: f.write(f'    {{"{n}", &{p}_mod, {sz:#x}, "{rel}"}},\n')
        f.write('    {0, 0, 0, 0}};\n')
        f.write(f'const char *pe2_program_exe = "{os.path.basename(find(gamedir, exe))}";\n')
        # argument sizes of the Windows functions the program imports: one DAISY does not have yet becomes a stub
        # that returns 0 and keeps the stack right (runtime/loader.c), instead of stopping the program
        import gzip, json
        try: sizes = json.load(gzip.open(os.path.join(HERE, 'tools', 'apiargs.json.gz'), 'rt'))
        except OSError: sizes = {}
        mine = {n.lower() for n, *_ in regs}; rows = set()
        # every function of the libraries the window layer implements: a stub there that ignores its arguments
        # (or one found with GetProcAddress) must still pop what Windows pops (runtime/w32glue.m desc_prepare)
        for b in WINDOW_LAYER_DLLS:
            if b + '.dll' in mine: continue
            for n, k in sizes.get(b, {}).items(): rows.add((b, n, k))
        for dll, names in os_imports([j[0] for j in jobs]).items():
            if dll in mine: continue
            b = dll.rsplit('.', 1)[0]; t = sizes.get(b, {})
            for n in names:
                if n in t: rows.add((b, n, t[n]))
                elif crt_family(b): rows.add((b, n, 0))
        f.write('const pe2_apiarg pe2_api_args[] = {\n')
        for b, n, k in sorted(rows): f.write(f'    {{"{b}", "{n}", {k}}},\n')
        f.write('    {0, 0, 0}};\n' + f'const uint32_t pe2_napi_args = {len(rows)};\n')
    rt = os.path.join(HERE, 'runtime')
    gui, why = gui_mode([j[0] for j in jobs])
    if plugin: gui, why = True, 'a plug-in (its editor is a window)'
    print('window layer:', 'full (32-bit GUI)' if gui else 'classic', '-', why)
    guifiles = {'gui32.m', 'gui32_font.m', 'gui32_more.m', 'gui32_wapi.m', 'w32glue.m'}
    srcs = [os.path.join(rt, f) for f in sorted(os.listdir(rt)) if f.endswith(('.c', '.s', '.m'))
            and (f not in guifiles if not gui else f != 'user32.m')
            and (f != 'steam32.c' or steam_ok(jobs))]   # the Steam bridge: only for a Steam game
    exe_out = os.path.join(outdir, os.path.splitext(os.path.basename(exe))[0].lower())
    outs = []
    for a in archs:
        out_a = exe_out if len(archs) == 1 else f'{exe_out}.{a}'
        r = link(a, gui, plugin, rt, outdir, out_a, srcs, [objpath(j + (a,)) for j in jobs])
        if r.returncode:
            print('@P compile 1.0', flush=True); print(r.stderr[-4000:]); sys.exit(r.returncode)
        outs.append(out_a)
    if len(outs) > 1:
        r = subprocess.run(['lipo', '-create', '-output', exe_out] + outs, capture_output=True, text=True)
        if r.returncode: print(r.stderr); sys.exit(r.returncode)
        for o in outs: os.remove(o)
    print('@P compile 1.0', flush=True); print('linked ' + exe_out + (f' ({" + ".join(archs)})' if arch != 'x86_64' else ''))

def link(arch, gui, plugin, rt, outdir, exe_out, srcs, objs):
    if arch == 'arm64':
        # arm64: the x86-64 glue is replaced by runtime/arm64/glue.c, and nothing is linked below 4 GB (arm64 macOS
        # refuses a small page zero); guest memory is a window the glue maps (runtime/pe2.h)
        srcs = [f for f in srcs if not f.endswith('.s')] + [os.path.join(rt, 'arm64', 'glue.c')]
        # the window layer's functions get typed arm64 invokers (runtime/w32glue.m call16); each file is compiled
        # as a wrapper that includes it, so the invokers see its static functions
        defs = (['-DPE2_GUI32'] if gui else []) + (['-DPE2_PLUGIN'] if plugin else [])
        for k, f in enumerate(srcs):
            if os.path.basename(f) in ('gui32.m', 'gui32_font.m', 'gui32_more.m', 'gui32_wapi.m', 'w32glue.m'):
                o = os.path.join(outdir, 'a64inv_' + os.path.basename(f))
                r = subprocess.run([sys.executable, '-I', '-B', os.path.join(HERE, 'tools', 'a64thunks.py'), '--invokers', f, o, '-I', rt] + defs, capture_output=True, text=True)
                if r.returncode: return r
                print(r.stdout.strip().splitlines()[0] if r.stdout.strip() else f'{f}: no invokers')
                srcs[k] = o
        cmd = CC_A64 + ['-O1', '-g', '-w'] + (['-DPE2_GUI32'] if gui else []) + (['-DPE2_PLUGIN'] if plugin else []) + ['-I', rt, f'-ffile-prefix-map={HERE}=.', f'-ffile-prefix-map={os.path.abspath(outdir)}=.', '-o', exe_out] + srcs + [os.path.join(outdir, 'modules.c')] + objs + \
              ['-Wl,-U,_pe2_layer_trace', '-Wl,-U,_pe2_present_surface', '-Wl,-w',
               '-framework', 'Cocoa', '-framework', 'Metal', '-framework', 'QuartzCore', '-framework', 'IOSurface', '-framework', 'OpenGL', '-framework', 'CoreGraphics', '-framework', 'CoreText', '-framework', 'ImageIO', '-framework', 'CoreServices', '-framework', 'AudioToolbox', '-framework', 'Security']
        return subprocess.run(cmd, capture_output=True, text=True)
    cmd = CC + ['-O1', '-g', '-w'] + (['-DPE2_GUI32'] if gui else []) + (['-DPE2_PLUGIN'] if plugin else []) + ['-I', rt, f'-ffile-prefix-map={HERE}=.', f'-ffile-prefix-map={os.path.abspath(outdir)}=.', '-o', exe_out] + srcs + [os.path.join(outdir, 'modules.c')] + objs + \
          ['-Wl,-U,_pe2_layer_trace', '-Wl,-U,_pe2_present_surface',   # weak hooks of the 64-bit layer (w64/d9glue.m): absent here, so 0
           '-Wl,-pagezero_size,0x1000', '-Wl,-image_base,0xa0000000', '-Wl,-no_pie', '-Wl,-no_fixup_chains', '-Wl,-w',   # without -no_fixup_chains a newer linker ignores the load address
          
           '-framework', 'Cocoa', '-framework', 'Metal', '-framework', 'QuartzCore', '-framework', 'IOSurface', '-framework', 'OpenGL', '-framework', 'CoreGraphics', '-framework', 'CoreText', '-framework', 'ImageIO', '-framework', 'CoreServices', '-framework', 'AudioToolbox', '-framework', 'Security'] + (['-framework', 'CoreText'] if gui else [])
    return subprocess.run(cmd, capture_output=True, text=True)

if __name__ == '__main__':
    main()

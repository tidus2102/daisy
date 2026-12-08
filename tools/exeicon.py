"""exeicon.py <program.exe> <out.icns>: the program's own icon, as a Mac icon.
Reads the largest image of the first icon group in the program's resources (PE32 or PE32+), writes it as a one-image
.ico, and lets the system's image tools (sips, iconutil) make the .icns. Exits 1 with a reason when there is none."""
import sys; sys.dont_write_bytecode = True
import os, struct, subprocess, tempfile, shutil, zlib

def resources(b):
    pe = struct.unpack_from('<I', b, 0x3c)[0]
    if b[pe:pe + 4] != b'PE\0\0': return None
    nsec, osz = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
    opt = pe + 24; dd = 96 if struct.unpack_from('<H', b, opt)[0] == 0x10b else 112   # data directories: PE32 / PE32+
    rva, size = struct.unpack_from('<II', b, opt + dd + 16)
    if not rva: return None
    secs = [struct.unpack_from('<IIII', b, opt + osz + 40 * i + 8) for i in range(nsec)]   # vsize, va, rawsize, rawptr
    def off(r):
        for vs, va, rs, rp in secs:
            if va <= r < va + max(vs, rs): return r - va + rp
        raise ValueError('rva %#x outside the file' % r)
    return off(rva), off

def entries(b, base, at):
    n = sum(struct.unpack_from('<HH', b, at + 12))
    for i in range(n):
        name, ptr = struct.unpack_from('<II', b, at + 16 + 8 * i)
        yield name, ptr

def find(b, base, typ, ident=None):
    """data (rva, size) of the first resource of a type (and id)"""
    for name, ptr in entries(b, base, base):
        if name != typ or not ptr >> 31: continue
        for nm2, p2 in entries(b, base, base + (ptr & 0x7fffffff)):
            if ident is not None and nm2 != ident: continue
            q = base + (p2 & 0x7fffffff)
            if p2 >> 31: q = base + (next(entries(b, base, q))[1] & 0x7fffffff)   # first language
            return struct.unpack_from('<II', b, q)
    return None

# A Windows program's icon is often only 32x32 (Mega Man X4's is 32x32, 16 colours). sips scales it smoothly, so the
# 1024-pixel Dock icon was a blur; a small icon is enlarged by whole pixels instead (nearest neighbour), which keeps
# the pixel art sharp. The PNG sips writes is read and written here directly: 8-bit RGB or RGBA, not interlaced.
def png_read(path):
    b = open(path, 'rb').read(); p = 8; idat = b''; w = h = ct = 0
    while p < len(b):
        n, t = struct.unpack_from('>I4s', b, p); c = b[p + 8:p + 8 + n]; p += 12 + n
        if t == b'IHDR':
            w, h, bd, ct, _, _, il = struct.unpack('>IIBBBBB', c)
            if bd != 8 or ct not in (2, 6) or il: return None
        elif t == b'IDAT': idat += c
    bpp = 4 if ct == 6 else 3; raw = zlib.decompress(idat); st = w * bpp; rows = []; prev = bytearray(st); i = 0
    for _ in range(h):
        f = raw[i]; line = bytearray(raw[i + 1:i + 1 + st]); i += 1 + st
        for x in range(st):
            a = line[x - bpp] if x >= bpp else 0; up = prev[x]; c = prev[x - bpp] if x >= bpp else 0
            if f == 1: line[x] = (line[x] + a) & 255
            elif f == 2: line[x] = (line[x] + up) & 255
            elif f == 3: line[x] = (line[x] + (a + up) // 2) & 255
            elif f == 4:
                pa, pb, pc = abs(up - c), abs(a - c), abs(a + up - 2 * c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else up if pb <= pc else c)) & 255
        rows.append(bytes(line if bpp == 4 else b''.join(bytes(line[k:k + 3]) + b'\xff' for k in range(0, st, 3)))); prev = line
    return w, h, rows

def png_write(path, w, h, rows):
    def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    body = zlib.compress(b''.join(b'\0' + r for r in rows), 9)
    open(path, 'wb').write(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0)) + chunk(b'IDAT', body) + chunk(b'IEND', b''))

def png_nearest(img, z, path):
    w, h, rows = img
    out = []
    for y in range(z):
        r = rows[y * h // z]
        out.append(b''.join(r[(x * w // z) * 4:(x * w // z) * 4 + 4] for x in range(z)))
    png_write(path, z, z, out)

def main(exe, out):
    b = open(exe, 'rb').read(); r = resources(b)
    if not r: sys.exit('no resources')
    base, off = r; g = find(b, base, 14)   # RT_GROUP_ICON
    if not g: sys.exit('no icon')
    gd = b[off(g[0]):off(g[0]) + g[1]]; n = struct.unpack_from('<H', gd, 4)[0]
    best = max((struct.unpack_from('<BBBBHHIH', gd, 6 + 14 * i) for i in range(n)), key=lambda e: ((e[0] or 256) * (e[1] or 256), e[5]))
    ic = find(b, base, 3, best[7])        # RT_ICON with that id
    if not ic: sys.exit('icon image missing')
    data = b[off(ic[0]):off(ic[0]) + ic[1]]
    t = tempfile.mkdtemp()
    try:
        ico = os.path.join(t, 'i.ico')
        open(ico, 'wb').write(struct.pack('<HHH', 0, 1, 1) + struct.pack('<BBBBHHII', *best[:6], len(data), 22) + data)
        png = os.path.join(t, 'i.png')
        if subprocess.run(['/usr/bin/sips', '-s', 'format', 'png', ico, '--out', png], capture_output=True).returncode: sys.exit('icon not readable')
        st = os.path.join(t, 'i.iconset'); os.mkdir(st)
        img = png_read(png); small = img and img[0] == img[1] and img[0] <= 64
        if img:
            # an old 16- or 256-colour icon has only a transparency mask, which sips turns into an alpha of 15 for the
            # visible pixels: the icon came out almost transparent (washed out). Two alpha values: the mask, so 0 / 255.
            al = {r[i + 3] for r in img[2] for i in range(0, len(r), 4)}
            if len(al) <= 2 and max(al) < 255:
                img = (img[0], img[1], [bytes(v if i % 4 != 3 else (255 if v else 0) for i, v in enumerate(r)) for r in img[2]])
                png_write(png, *img)   # sips scales a large one from the corrected image
        for s in (16, 32, 128, 256, 512):
            for k, z in ((1, s), (2, s * 2)):
                nm = 'icon_%dx%d%s.png' % (s, s, '@2x' if k == 2 else '')
                if small: png_nearest(img, z, os.path.join(st, nm))
                else: subprocess.run(['/usr/bin/sips', '-z', str(z), str(z), png, '--out', os.path.join(st, nm)], capture_output=True)
        if subprocess.run(['/usr/bin/iconutil', '-c', 'icns', st, '-o', out], capture_output=True).returncode: sys.exit('icon set not made')
    finally:
        shutil.rmtree(t, ignore_errors=True)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

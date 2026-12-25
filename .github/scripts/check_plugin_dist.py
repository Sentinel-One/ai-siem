"""Compare two plugin dist trees by content.

Zip bundles (.skill, .plugin) are compared by member name, CRC and size, so a
rebuild that only changes zip timestamps counts as current. Every other file is
compared byte for byte. Exits 1 and names each file that differs.

Usage: python3 check_plugin_dist.py <committed-dist> <rebuilt-dist>
"""
import sys, os, zipfile
a, b = sys.argv[1], sys.argv[2]
def walk(root):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f); out[os.path.relpath(p, root)] = p
    return out
A, B = walk(a), walk(b)
bad = sorted(set(A) ^ set(B))
for rel in sorted(set(A) & set(B)):
    pa, pb = A[rel], B[rel]
    if rel.endswith(('.skill', '.plugin', '.zip')):
        za = sorted((i.filename, i.CRC, i.file_size) for i in zipfile.ZipFile(pa).infolist())
        zb = sorted((i.filename, i.CRC, i.file_size) for i in zipfile.ZipFile(pb).infolist())
        if za != zb: bad.append(rel)
    elif open(pa, 'rb').read() != open(pb, 'rb').read():
        bad.append(rel)
for r in bad: print('differs:', r)
print(f'{len(A)} files compared, {len(bad)} differ')
sys.exit(1 if bad else 0)

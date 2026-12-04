#!/usr/bin/env python3
"""Find runs of consecutive normalised tokens shared between candidate code and a reference tree."""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

C_EXT = ('.c', '.h', '.S', '.s', '.inc')
KEYWORDS = frozenset('''
auto break case char const continue default do double else enum extern float for goto if inline
int long register restrict return short signed sizeof static struct switch typedef union unsigned
void volatile while _Bool _Static_assert define include ifdef ifndef endif elif undef pragma
'''.split())
NUM_RE = re.compile(r'(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)[uUlLfF]*$')
TOKEN_RE = re.compile(r'''
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
  | (?P<tok>[A-Za-z_][A-Za-z0-9_]*|\.?\d[\w.]*|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^!=<>]=|\#\#|.)
''', re.S | re.X)
INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include\b[^\n]*', re.M)


def is_table(run):
    return len({t for t in run if t[0].isalpha() or t[0] == '_'} - {'NUM', 'STR'}) <= 3


def tokenize(text, mode):
    toks, lines = [], []
    line = 1
    text = INCLUDE_RE.sub('', text)
    for m in TOKEN_RE.finditer(text):
        kind = m.lastgroup
        s = m.group()
        if kind == 'tok' or kind == 'str':
            if kind == 'str':
                t = s if mode == 'exact' else 'STR'
            elif NUM_RE.match(s):
                t = s.lower() if mode == 'exact' else 'NUM'
            elif mode == 'exact' or s in KEYWORDS or not (s[0].isalpha() or s[0] == '_'):
                t = s
            else:
                t = 'ID'
            toks.append(t)
            lines.append(line)
        line += s.count('\n')
    return toks, lines


def iter_files(root):
    for d, _, fs in os.walk(root):
        for f in sorted(fs):
            if f.endswith(C_EXT):
                yield os.path.join(d, f)


def read(path):
    with open(path, encoding='utf-8', errors='replace') as fh:
        return fh.read()


class Reference:
    def __init__(self, roots, k, mode, cap=64):
        self.k = k
        self.files, self.toks, self.lines = [], [], []
        self.index = defaultdict(list)
        intern = {}
        for root in roots:
            for path in iter_files(root):
                t, l = tokenize(read(path), mode)
                ids = [intern.setdefault(x, len(intern)) for x in t]
                fi = len(self.files)
                self.files.append(os.path.relpath(path, root))
                self.toks.append(ids)
                self.lines.append(l)
                for i in range(len(ids) - k + 1):
                    bucket = self.index[tuple(ids[i:i + k])]
                    if len(bucket) < cap:
                        bucket.append((fi, i))
        self.intern = intern


def scan_fragment(ref, toks, lines, k):
    ids = [ref.intern.get(t, -1 - n) for n, t in enumerate(toks)]
    found = []
    i = 0
    while i <= len(ids) - k:
        best = None
        for fi, j in ref.index.get(tuple(ids[i:i + k]), ()):
            rt = ref.toks[fi]
            n = k
            while i + n < len(ids) and j + n < len(rt) and ids[i + n] == rt[j + n]:
                n += 1
            if best is None or n > best[0]:
                best = (n, fi, j)
        if best is None:
            i += 1
            continue
        n, fi, j = best
        run = toks[i:i + n]
        if not is_table(run):
            found.append({
                'tokens': n,
                'candidate_lines': [lines[i], lines[i + n - 1]],
                'reference_file': ref.files[fi],
                'reference_lines': [ref.lines[fi][j], ref.lines[fi][j + n - 1]],
            })
        i += n
    return found


def added_fragments(repo, base, head):
    out = subprocess.run(
        ['git', '-C', repo, 'diff', '-U0', '--no-color', '--diff-filter=AM', f'{base}...{head}', '--'] +
        [f'*{e}' for e in C_EXT],
        check=True, capture_output=True, text=True).stdout
    frags, path, buf, start, cur = [], None, [], 0, 0

    def flush():
        if path and buf:
            frags.append((path, start, '\n'.join(buf)))

    for ln in out.splitlines():
        if ln.startswith('+++ '):
            flush()
            path, buf = (ln[6:] if ln.startswith('+++ b/') else None), []
        elif ln.startswith('@@'):
            flush()
            buf = []
            start = cur = int(re.search(r'\+(\d+)', ln).group(1))
        elif ln.startswith('+') and path:
            buf.append(ln[1:])
            cur += 1
    flush()
    return frags


def candidate_fragments(args):
    if args.base:
        return added_fragments(args.repo, args.base, args.head)
    return [(os.path.relpath(p, root), 1, read(p)) for root in args.candidate for p in iter_files(root)]


def run_mode(args, frags, mode, k):
    ref = Reference(args.reference, k, mode)
    results = []
    for path, first, text in frags:
        toks, lines = tokenize(text, mode)
        for m in scan_fragment(ref, toks, [first + x - 1 for x in lines], k):
            m['candidate_file'] = path
            results.append(m)
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--reference', action='append', required=True, help='reference tree (repeatable)')
    ap.add_argument('--candidate', action='append', default=[], help='candidate tree (repeatable)')
    ap.add_argument('--repo', default='.')
    ap.add_argument('--base', help='scan only lines added since this commit')
    ap.add_argument('--head', default='HEAD')
    ap.add_argument('--mode', choices=['exact', 'ident', 'full'], default='exact',
                    help='exact: raw tokens; ident: identifiers -> ID; full: also numbers -> NUM')
    ap.add_argument('--threshold', type=int, default=32, help='fail on runs of at least this many tokens')
    ap.add_argument('--warn', type=int, help='also report shorter runs down to this length, without failing')
    ap.add_argument('--calibrate', type=int, nargs='*',
                    help='report match counts at each of these thresholds for every mode, never fail')
    ap.add_argument('--json', help='write all matches here')
    args = ap.parse_args()
    if not args.base and not args.candidate:
        ap.error('give --base or --candidate')

    frags = candidate_fragments(args)
    ntok = sum(len(tokenize(t, 'exact')[0]) for _, _, t in frags)
    print(f'candidate: {len(frags)} fragments, {ntok} tokens')

    if args.calibrate:
        ks = sorted(args.calibrate)
        report = {}
        for mode in ('exact', 'ident', 'full'):
            matches = run_mode(args, frags, mode, ks[0])
            report[mode] = matches
            counts = ' '.join(f'>={k}:{sum(m["tokens"] >= k for m in matches)}' for k in ks)
            files = ' '.join(f'>={k}:{len({m["candidate_file"] for m in matches if m["tokens"] >= k})}' for k in ks)
            print(f'{mode:5} matches {counts}')
            print(f'{mode:5} files   {files}')
        if args.json:
            with open(args.json, 'w') as fh:
                json.dump(report, fh, indent=1)
        return 0

    matches = run_mode(args, frags, args.mode, min(args.warn or args.threshold, args.threshold))
    for m in sorted(matches, key=lambda m: -m['tokens']):
        level = 'BLOCK' if m['tokens'] >= args.threshold else 'review'
        print('{level:6} {candidate_file}:{c[0]}-{c[1]}  {tokens} tokens  ~ reference {reference_file}:{r[0]}-{r[1]}'.format(
            level=level, c=m['candidate_lines'], r=m['reference_lines'], **m))
    if args.json:
        with open(args.json, 'w') as fh:
            json.dump(matches, fh, indent=1)
    blocking = sum(m['tokens'] >= args.threshold for m in matches)
    print(f'{blocking} blocking match(es) of >= {args.threshold} tokens, '
          f'{len(matches) - blocking} to review ({args.mode})')
    return 1 if blocking else 0


if __name__ == '__main__':
    sys.exit(main())

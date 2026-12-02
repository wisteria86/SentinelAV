"""Render the acceptance tables of models/<run>/evaluation.json as Markdown (pasted into HANDOFF.md)."""
import json
import sys
from pathlib import Path

FT = Path(r'F:\SentinelAV-Work\finetune')
CUTS = ('0.5', '0.7', '0.9', '0.95', '0.98', '0.99')


def pct(x, d=1):
    return f'{100 * x:.{d}f}%'


def main():
    run = sys.argv[1]
    d = json.loads((FT / 'models' / run / 'evaluation.json').read_text())
    o, f = 'original', 'finetuned'
    out = []
    w = out.append
    w('### Cut-offs (from clean CALIBRATE threshold part + downloaded installers held out; floor 0.98)\n')
    w('| Type | Held-out clean files | Highest clean score, original | Highest clean score, fine-tuned | Proposed cut-off |')
    w('|---|---|---|---|---|')
    for k, v in d['cutoffs'][f].items():
        w(f"| {k} | {v['calibrate_threshold_files']} | {d['cutoffs'][o][k]['highest_clean']:.3f} | {v['highest_clean']:.3f} | **{v['cutoff']}** |")
    cr = d['clean_report']
    w(f"\n### Test 1: clean REPORT half ({cr[f]['files']} files; {cr[f]['files_not_in_training']} have a sha256 not in any training set)\n")
    w('| Files at or above | ' + ' | '.join(CUTS) + ' | At proposed cut-offs | Max |')
    w('|---|' + '---|' * (len(CUTS) + 2))
    for m in (o, f):
        r = cr[m]
        w(f"| {m} | " + ' | '.join(str(r['at_or_above'][c]) for c in CUTS) + f" | {r['at_proposed_cutoffs']} | {r['max']:.3f} |")
    for m in (o, f):
        r = cr[m]
        w(f"| {m}, unseen sha256 only | " + ' | '.join(str(r['at_or_above_unseen_only'][c]) for c in CUTS) + ' | | |')
    w(f"\nRate at ≥0.9: original {pct(cr[o]['rate_at_0_9'], 3)}, fine-tuned {pct(cr[f]['rate_at_0_9'], 3)} (limit 0.1%).\n")
    w('Top 20 clean REPORT files, fine-tuned model:\n')
    w('| # | Score | Type | Product | Path | sha256 in training |')
    w('|---|---|---|---|---|---|')
    for i, t in enumerate(cr[f]['top20'], 1):
        w(f"| {i} | {t['score']:.4f} | {t['kind']} | {t['product']} | `{t['path']}` | {'yes' if t['in_training'] else 'no'} |")
    dv = d['dev']
    w(f"\n### Test 2: MalwareBazaar dev ({dv[f]['samples']} PE samples; detection = share at or above cut-off)\n")
    w('| Model | ' + ' | '.join(CUTS) + ' | At proposed cut-offs |')
    w('|---|' + '---|' * (len(CUTS) + 1))
    for m in (o, f):
        w(f'| {m} | ' + ' | '.join(pct(dv[m]['rates'][c]) for c in CUTS) + f" | {pct(dv[m]['at_proposed_cutoffs'])} |")
    w('\nBy type:\n')
    w('| Type | Model | n | ' + ' | '.join(CUTS) + ' |')
    w('|---|---|---|' + '---|' * len(CUTS))
    for k in ('Win32', 'Win64', 'Dot_Net'):
        for m in (o, f):
            r = dv[m]['by_kind'][k]
            w(f"| {k} | {m} | {r['n']} | " + ' | '.join(pct(r[c]) for c in CUTS) + ' |')
    w('\nFamilies with samples below 0.98 (fine-tuned; below / total):\n')
    w(', '.join(f'{a} {b}/{c}' for a, b, c in dv[f]['families_below_0_98']))
    w('\nSame list, original: ' + ', '.join(f'{a} {b}/{c}' for a, b, c in dv[o]['families_below_0_98']))
    et = d['ember_test_week']
    w('\n### Test 3: EMBER2024 newest test week (2024-12-08..14)\n')
    w('| Type | Model | AUC | Detection ' + ' | '.join(CUTS) + ' | False alarms ' + ' | '.join(CUTS) + ' |')
    w('|---|---|---|' + '---|' * (2 * len(CUTS)))
    for k in ('Win32', 'Win64', 'Dot_Net'):
        for m in (o, f):
            r = et[m][k]
            w(f"| {k} | {m} | {r['auc']:.5f} | " + ' | '.join(pct(r['detection'][c]) for c in CUTS) + ' | '
              + ' | '.join(pct(r['false_alarm'][c], 3) for c in CUTS) + ' |')
    sizes = ', '.join(f"{k} {et[f][k]['malicious']} malicious / {et[f][k]['benign']} benign" for k in ('Win32', 'Win64', 'Dot_Net'))
    w(f'\nRows per type: {sizes}.')
    bv = d['bazaar_train_val']
    w(f"\n### Validation only (not an acceptance test): held-out 10% of training malware ({bv[f]['rows']} rows)\n")
    w('| Model | ' + ' | '.join(CUTS) + ' |')
    w('|---|' + '---|' * len(CUTS))
    for m in (o, f):
        w(f'| {m} | ' + ' | '.join(pct(bv[m]['rates'][c]) for c in CUTS) + ' |')
    text = '\n'.join(out) + '\n'
    (FT / 'models' / run / 'tables.md').write_text(text, encoding='utf-8')
    print(text)


if __name__ == '__main__':
    main()

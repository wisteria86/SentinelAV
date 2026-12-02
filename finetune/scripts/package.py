"""Package a fine-tuned run as an UNSIGNED drop-in payload for pe_ensemble.validate (not activated, not signed).

Writes models/<run>/ensemble-payload.json (the 'payload' object install_benchmark_models.py signs and wraps in an
envelope) and models/<run>/SHA256SUMS.txt. Validates the payload with the repository's own pe_ensemble.validate and
checks that the payload scores a few vectors exactly like ft_common.ensemble.
"""
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ft_common import FT, MEMBERS, dump, load_booster_texts  # noqa: E402


def main():
    run = sys.argv[1]
    folder = FT / 'models' / run
    ev = json.loads((folder / 'evaluation.json').read_text())
    from sentinelav.detection.pe_classifier import FEATURE_REVISION
    from sentinelav.detection.pe_ensemble import validate
    texts = load_booster_texts(folder)
    members = {m: dict(model_text=t, model_sha256=hashlib.sha256(t.encode()).hexdigest(), feature_count=2568) for m, t in texts.items()}
    cut = {k: v['cutoff'] for k, v in ev['cutoffs']['finetuned'].items()}
    model = dict(schema=3, algorithm='lightgbm-pe-ensemble-v1', extractor='ember2024-v3', extractor_revision=FEATURE_REVISION,
                 formats=['Win32', 'Win64', 'Dot_Net'], feature_count=2568, members=members,
                 review_threshold=max(cut.values()), review_thresholds=cut, validated=False,
                 validation=dict(source='SentinelAV EMBER2024 fine-tune ' + run + '; see F:/SentinelAV-Work/finetune/HANDOFF.md'),
                 provenance=dict(repository='joyce8/EMBER2024-benchmark-models', license='Apache-2.0',
                                 fine_tune='LightGBM init_model continuation; original 500 trees per member unchanged'),
                 fusion='Equal mean of specialist/general PE logits; correlated evidence, no automatic actions')
    validate(model)
    (folder / 'ensemble-payload.json').write_text(json.dumps(model, sort_keys=True, separators=(',', ':')), encoding='utf-8', newline='\n')
    lines = [f'{members[m]["model_sha256"]}  EMBER2024_{m}.model' for m in MEMBERS]
    raw = (folder / 'ensemble-payload.json').read_bytes()
    lines.append(f'{hashlib.sha256(raw).hexdigest()}  ensemble-payload.json')
    (folder / 'SHA256SUMS.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
    # File bytes on disk must equal the text the digest covers (newline='\n', utf-8).
    for m in MEMBERS:
        assert hashlib.sha256((folder / f'EMBER2024_{m}.model').read_bytes()).hexdigest() == members[m]['model_sha256']
    # The repository's predict_vector must score exactly like the evaluation code (ft_common.ensemble).
    import numpy as np
    from ft_common import boosters, ensemble, load_bazaar
    from sentinelav.detection.pe_ensemble import predict_vector
    d = load_bazaar('dev')
    pick = np.random.default_rng(0).choice(len(d['X']), 60, replace=False)
    ours = ensemble(boosters(texts), d['X'][pick], d['kind'][pick])
    theirs = np.array([predict_vector(model, d['X'][i], str(d['kind'][i]))['model_score'] for i in pick])
    worst = float(np.abs(ours - theirs).max())
    assert worst < 1e-9, worst
    print('repository predict_vector agrees with evaluation scoring; max diff', worst)
    total = sum(len(t) for t in texts.values())
    dump(dict(cutoffs=cut, total_chars=total, member_chars={m: len(t) for m, t in texts.items()}), folder / 'package.json')
    print('\n'.join(lines))
    print('total chars', total, 'cutoffs', cut)


if __name__ == '__main__':
    main()

# EMBER2024 fine-tuning scripts

These are the scripts that produced the fine-tuned models in `models/finetuned/`
(final-v2, the main model, and final-v3, the confirmation model). The full report
of how they were used, the data and the results is `models/finetuned/HANDOFF.md`.

## Where these files came from

The original scripts lived only in `F:\SentinelAV-Work\finetune\scripts` and
`...\guest`, outside the repository, and were deleted in a disk cleanup on
25 November 2026. On 2 December 2026 they were rebuilt from the recorded history
of the session that wrote them: every file write and edit, plus every
successful shell edit, was replayed in time order.

Checks on the rebuild:
- all 32 files compile, and every import between them resolves
- every recorded edit applied cleanly (0 failures)
- line positions match what the original session printed at the time
- the LightGBM parameters in `train.py` equal the ones saved in
  `final-v2/train-log.json` and `final-v3/train-log.json`, and its arguments
  match the arguments recorded there

They should match the originals, but they could not be compared byte for byte,
because the originals no longer exist.

## Contents

| Stage | Files |
|---|---|
| Shared helpers | `scripts/ft_common.py` |
| Collect malware (sealed, never opened on the host) | `scripts/collect.py`, `scripts/daily_fetch.py`, `scripts/daily_select.py`, `scripts/daily_replan.py`, `scripts/daily_common.py`, `scripts/daily_pipeline.py` |
| Collect clean software | `scripts/download_clean.py`, `scripts/download_devtools.py`, `scripts/download_oem.py`, `scripts/winget_collect.py` |
| Extract features (malware inside the offline Windows Sandbox only) | `scripts/sandbox_run.py`, `scripts/sandbox_daily.py`, `guest/extract_guest.py`, `guest/extract_daily.py`, `scripts/convert_bazaar.py`, `scripts/convert_daily.py`, `scripts/extract_clean.py`, `scripts/extract_downloads.py`, `scripts/ember_replay.py` |
| Check the guest runtime gives identical features | `scripts/check_runtime.py`, `scripts/compare_runtime.py` |
| Choose settings (validation data only) | `scripts/select_config.py`, `scripts/sweep_v2.py`, `scripts/sweep_v3.py`, `scripts/select_v3.py`, `scripts/cascade.py` |
| Train, shrink and evaluate | `scripts/train.py`, `scripts/slim.py`, `scripts/evaluate.py` |
| Package and report | `scripts/package.py`, `scripts/handoff_tables.py` |

## Running them

They will not run as they are:
- **Paths:** they expect the work folder `F:\SentinelAV-Work\finetune`.
- **Data:** the training data and features were deleted, so it would all need re-collecting.
- **Code:** they import SentinelAV code from the repository (`src`).
- **Key:** malware download needs an abuse.ch key in the environment variable `ABUSECH_AUTH_KEY`.

The step order is in `HANDOFF.md`, section 7.

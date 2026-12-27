# Addendum of 27 December 2026 to pre-registration JEPA-SECLM-T4-01

**Frozen file:** `prereg/JEPA-SECLM-T4-01.json`
**SHA-256:** `641943538f9430a9a56e27595d746db3cfd46c0d6f1d8aa993381f080ea05ca5`

The frozen file is not changed. No hypothesis, threshold, number or dataset digest is changed by this addendum. It only says which entries were already known when the file was committed.

## Entries that record results already obtained

The frozen file was committed on 26 December 2026 (commit `b1dffca`). The same commit contains the trained CPU model with its held-out evaluation, and the corpus seal with its audits. The entries below therefore record measurements and checks that had already been done. They are not predictions, and meeting them is not a prospective test.

| Entry | What was already known | Where it is recorded |
|---|---|---|
| H1 | Held-out AUROC of the CPU scorer 0.7026, 95 % cluster bootstrap interval 0.6168 to 0.7859, gain over the length baseline 0.1529 | `artifacts/jepa_seclm/jepa_seclm_cpu_model_v1.json`, key `heldout_evaluation` |
| NC1 | Length-only held-out AUROC 0.5497. The frozen file gives this measured value as the expected value, and H1 quotes it too | same key, and `artifacts/jepa_seclm/jepa_seclm_unified_v4.sha256.json`, key `audits` |
| NC2 | Held-out AUROC with shuffled training labels 0.5495. The frozen file gives 0.50 as the expected value and 0.60 as the limit | `artifacts/jepa_seclm/jepa_seclm_cpu_model_v1.json`, key `heldout_evaluation` |
| H4 | 0 comments, 272 of 272 candidates compiled, no task and no `pub fn` name shared between train and test, metadata-only AUROC 0.50, historical-scheme AUROC 0.50 | `artifacts/jepa_seclm/jepa_seclm_unified_v4.sha256.json`, key `audits` |
| NC3 | 0 verdict-token hits, and all five metadata-only AUROCs equal to 0.50 | same key |

These values were read in the two files above and computed again from the committed corpus and model on 27 December 2026, with the same results. The compile check was repeated with `rustc` 1.96.1; the seal records `rustc` 1.100.0.

## Entries that are prospective

- **H2** (the 7B adapter trained on the T4) is prospective. The commit contains no T4 training result.
- **H3** (the quantized CPU export compared with that adapter) is prospective. The commit contains no result for it, and it depends on H2.

NC4 is a rule for refusing T4 receipts that in fact ran on the CPU. It applies once a T4 receipt exists, so it has no recorded result here.

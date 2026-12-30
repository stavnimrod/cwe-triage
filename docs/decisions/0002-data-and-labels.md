# 2. Data and labels

## Context

Each CVE can have several CWE labels, assigned by NVD, by CISA or by the organization that published it (a CNA). We need one fixed dataset and one training label per CVE. The numbers below come from the NVD files downloaded on 2026-12-29 and exclude rejected CVEs.

- NVD labeled 69% of the CVEs published in 2022, but only 3% of those published in 2026. CNAs now provide most labels.
- 11% of labeled CVEs have more than one distinct CWE.
- Sources often describe the same problem at different levels of detail, such as CWE-787 and its child CWE-121.

## Options

- **Download:** NVD's yearly files, or its API.
- **Several labels per CVE:** train on all of them, or choose one by ranking the sources.
- **Level of detail:** keep the original CWEs, or roll them up to MITRE's view 1003, a list of 130 CWEs for labeling published CVEs.
- **Number of classes:** 25, 50, 75 or 100, plus "other".

## Choice

- Download the yearly files once and use them for every experiment.
- Choose one label per CVE:
  1. Drop NVD's placeholders.
  2. Roll specific CWEs up to view 1003, and drop CWEs that are too broad for it.
  3. Use the best-ranked source that still has a label: NVD, then CISA, then CNAs.
  4. If that source gives several, prefer the most specific, then the most common in the training data.
- Drop CVEs that end up without a label (20%).
- Keep the 100 most common classes in the training data, plus "other".
- Score against the chosen label. Also report a second score that accepts any of the CVE's original labels.

## Why

- **Fixed files:** NVD edits old records, so downloading again would change the results.
- **Rolling up:** it raises agreement between NVD and CNAs from 68% to 81%. It also keeps the labels comparable over time, as the main source changes from NVD to CNAs.
- **Source order:** NVD covers all products and years. After rolling up, CISA agrees with it on 93% of CVEs and CNAs on 81%. This measures consistency, not correctness.
- **Tie-break:** on CVEs where NVD gives one label and a CNA gives several, this rule picks NVD's label 84% of the time. Choosing the most common alone does so 77% of the time.
- **100 classes:** the 100 most common classes before 2025 cover 97% of labeled CVEs from 2026, compared with 86% for 50 classes. Predictions can later be merged into fewer classes without retraining, but not split into more.

The cost is a long tail. Classes 51-100 cover about 10% of the CVEs from 2026 but count for half of macro-F1, so results are also reported separately for the 50 most common classes.

## What would change our mind

- Classes 51-100 score too low to be useful. We would then merge the weakest into "other".
- A hand review showing that CNA labels are often more accurate than NVD's.

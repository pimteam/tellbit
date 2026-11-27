---
license: apache-2.0
language:
- en
library_name: lightgbm
pipeline_tag: tabular-classification
tags:
- bot-detection
- web-security
- nginx
- lightgbm
- tabular-classification
- c
---
# Tellbit — Tiny Bot Behavior Detector: model card

Model `tellbit-v1` (k = 5). Every number below is copied from an internal evaluation report. Client site names are not used.
*tinybot is the original working name; internal identifiers (`libtinybot`, `tinybotd`, `tb_*`) keep it.*

## 1. Summary
A tiny gradient-boosted decision-tree model (LightGBM, 300 trees, ~1 MB text, 67 numeric features) that predicts, from the **first k = 5 requests of an HTTP session**, whether
the session is a vulnerability scanner / brute-force bot. It runs without Python or a GPU: a C library (`libtinybot`) and a daemon (`tinybotd`) read nginx access logs, build the
features, and write a score per session. In shadow mode the daemon only writes decisions; it never acts on traffic.
Operating points (k = 5): **flag** at score ≥ 0.9579 (false-positive rate 0.1 % on the calibration data), **watch** at ≥ 0.3754 (FPR 1 %).

## 2. Intended use and out of scope
- Intended: early triage of web-server traffic (sessions of 5+ requests) on nginx servers; shadow-mode evidence for rate-limit / block lists; research.
- Not intended: automatic blocking without review of the flagged cases; judging single requests; sessions shorter than 5 requests (no decision is made); identifying people.
- Not validated: non-nginx servers, servers behind a CDN that hides client IPs, APIs / SPAs, sites that are not mostly WordPress / PHP.

## 3. Input and output
- Input: one access-log line per request (format with `$host`, `$remote_addr`, `$time_local`, `$request`, `$status`, `$body_bytes_sent`, `$http_referer`, `$http_user_agent`,
  optionally `$request_time` / `$upstream_response_time`). A session is host + client IP + User-Agent with a 1800 s inactivity gap.
- Features (67): 43 request-prefix features (status shares, methods, path classes, bytes, timing, ...), 11 `lpm_*` features in which statuses 444 and 429 are masked as
  *local policy*, 5 behaviour features, 3 host-local counters (`h_*`: how many other sessions of the same host asked for the same paths, past traffic only, 30-day window),
  5 global path statistics from the shipped path table (`g_*`, computed from training labels only).
- Not used as features: user-agent class, IP class, ASN, browser family, verified-crawler flag (label-only columns).
- Output (daemon): one JSON line per decision: host, times of the 1st and k-th request, byte offset of the k-th line, salted source hash `actor`, `declared_bot` (0/1),
  `score`, `level` (flag / watch). No IP, User-Agent or path is written.

## 4. Training data and labels
- the operator's shared server (53 WordPress sites): 30 days, 5 122 436 requests, 997 996 sessions; 90 106 sessions with ≥ 5 requests (internal evaluation report). Mostly WordPress / PHP sites on nginx.
- Labels are **hindsight labels (v6)**, produced by rules over the whole session (sensitive paths, login POST floods, 404 / PHP-404 shares, scanner user agents, datacenter
  networks, ...) and a "good" side of humans, verified crawlers and declared bots; sessions that no rule fires on are *unlabeled* and are not used for training or scoring. Labels
  are not ground truth: the model partly learns the label rules. Declared bots and verified crawlers are treated as good traffic.
- Evaluation is out-of-fold by host group (5 folds over sites), so no site is scored by a model that saw it in training.

## 5. Results (frozen numbers)
the operator's shared server, k = 5, out-of-fold, host-local counters simulated online (past traffic only) (internal evaluation report):
| operating point | FPR | recall (all bad sessions) | 95 % CI |
|---|---|---|---|
| @1 % | 0.999 % (273 FP) | 98.6 % | – |
| @0.1 % | 0.099 % (27 FP) | 94.0 % | [89.4 %, 97.5 %] |
Second server (not in training, final model without retraining, fixed the operator's shared server thresholds) (internal evaluation report):
| operating point | FPR | recall | 95 % CI of recall | declared-bot flagged share | ex-human flagged share |
|---|---|---|---|---|---|
| @1 % | 0.296 % (31 FP of 10 484 good) | 95.4 % | [94.1 %, 96.5 %] | 16.9 % | 1.99 % |
| @0.1 % | 0.019 % (2 FP) | 90.3 % | [88.5 %, 92.0 %] | 1.2 % | 0.59 % |
Rules-only baseline at k = 5 / @0.1 %: 75.0 % (the operator's shared server), 79.8 % (second server) (internal evaluation report). Recall at k = 3 is lower (second server @0.1 %: 67.2 %), at k = 10 higher (94.2 %).
Note the second server has few good sessions: a 0.1 % FPR means 2 sessions, so the interval is wide.
**Memory limits do not change the numbers** (max 3000 paths per host: the operator's shared server @0.1 % 26 FP / 94.1 %, second server 4 FP / 90.4 %; unlimited 27 FP / 94.0 %, 2 FP / 90.3 %) (internal evaluation report).

## 6. Speed and memory (C implementation)
Bit-identical floats to the Python reference on x86_64 and aarch64 (golden tests, 0 differences, fuzz and ASAN/UBSAN clean) (internal evaluation report).
~430–470 k log lines/s (x86_64), ~620–640 k lines/s (aarch64) single thread; 30 days of traffic of 53 sites in ~8 s; ~45 MB RSS at the default limit of 3000 paths per host.
Bounded memory against floods: limits on paths per host, unknown host groups, open sessions; allocation failures are counted, never abort. Worst measured flood: 122 MB (unit
limits). Daemon in production shadow: ~30 MB.

## 7. Limitations (read before use)
1. **The model cannot distinguish site policy from scanner behaviour.** Only 444 and 429 are masked as local policy. In the training data a 403 is almost always a scanner
   response (71 % of sessions whose k-th request is 403; declared bots / verified crawlers 0.5 %). Sites that intentionally answer some crawlers or clients with 403 will see those
   clients scored like scanners. In shadow mode on one such site, 12.9 % of flags and 54 % of watch decisions were declared bots answered with 403. Use the `declared_bot` output
   field when reviewing, and do not block on the model's decision alone on such sites. Planned: an optional log field marking policy blocks, so that policy 403s can be masked like 444/429.
   [TODO before release: update the shadow numbers after the 14-day run.]
2. **Labels are hindsight rules, not human ground truth.** Recall is recall against those rules; precision on a new site is unknown until reviewed. A first review of ~30 flagged /
   watch cases on one site found scanners in the top band, and a mix of blocked crawlers, a mail client prefetching images and cached-asset-only humans in the lower bands
   (small, biased sample, not a precision estimate).
3. **Same operator.** All training and evaluation data (including the second server and the shadow server) come from servers of one operator; generalisation to other operators is untested.
3b. **Traffic mix.** Trained and evaluated on WordPress-heavy nginx sites. Other stacks are untested. **[Open: test on non-WordPress servers.]**
4. **Session definition.** A scanner that rotates the User-Agent on every request becomes many short sessions; use `actor` (salted IP hash) to group them. UA-less requests are
   singleton sessions that only feed the counters.
5. **Warm-up.** Host-local features need past traffic of the same host; a cold start scores worse for the first days (replay of rotated logs at start warms the counters).
6. **Declared bot ≠ verified.** `declared_bot` only checks for `bot`, `crawl`, `spider`, `slurp`, `+http` in the User-Agent; it can be forged and is never a model input.
7. Hash-collision risk on 64-bit session identities is accepted (cost: one wrong counter).
8. No evaluation under adaptive adversaries who know the model.

## 8. Privacy
The daemon works on server-side logs only and writes no IP, User-Agent or path; the source hash uses a secret salt (a known salt would make IPv4 hashes reversible). The model
weights contain no client data other than aggregate path statistics in `g_*` (path table). The shipped path table stores no path strings. Each entry is the first 64 bits of the SHA-256 of the lower-cased path (query string and fragment removed), with two counts: the number of
training site groups on which the path was seen in good sessions and in bad sessions. The table cannot be enumerated; it can only answer whether a given path was seen, not on which site.
As a consequence, the table cannot be inspected by readers; example signals are described in generalized form in the article. (Reason: unfiltered paths can contain client domains, so a denylist filter is not reliable.)

## 9. Reproducibility
Labels v6 and features v3 (variant E) are frozen; the model is LightGBM 4.7.0, `model/tellbit-v1-k5.txt`. Results on x86_64 and aarch64 may differ in the last bits of the Python
reference scores; the C inference equals the Python reference exactly on each architecture.
**What can be checked here:** `stream/golden_public_v1.py` regenerates a synthetic log from a fixed seed and checks that `tinybotd` (C) and the Python reference produce the
decisions in `testdata/synthetic-v1.expected.tsv` (all 67 features exactly, scores to 1e-12 between C and Python); `stream/test_tinybotd.py`, `stream/test_hashed_table.py`
and `stream/test_stream_v3.py` test the daemon, the hashed table and the bounded-memory behaviour.
**What cannot:** the evaluation scripts depend on private log-derived databases and are not published; the numbers in this card come from internal evaluation reports.
The label rules (section 4) are described in the accompanying article.

## 10. Citation and missing evidence
- License: Apache-2.0 for code and weights. Cite with `CITATION.cff` (Bob Handzhiev, Kiboko Labs / Cerebral Consulting).
- Missing evidence: a shadow period of 14 days (currently a few days), per-case review beyond a small sample, a non-WordPress server, other operators.

## Acknowledgments
The code, evaluation and documentation were developed with Claude (Anthropic) as an AI coding assistant, under the author's direction and review.
Author: Bob Handzhiev, Kiboko Labs / Cerebral Consulting. License: Apache-2.0.

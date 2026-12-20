# cyber-alerts-receipts

This is read-only evidence for the Cyber Alerts monitoring task. The workflow reads official feeds three times an hour and records exactly what was served and when. It never writes to the app repository `abulfateh/cyber-alerts-feed`, never publishes and never sends notifications.

The workflow token belongs to this repository only.

## Files

- `receipts/latest.json` is the latest run. Each commit is an immutable receipt. Read it at a commit SHA.
- `raw/<sha256>.xml` holds the exact bytes of each feed response, stored once per distinct hash, so anyone can recompute the SHA-256.
- `collector/collect.py` is the collector (Python standard library only), with offline tests in `collector/test_collect.py`.
- `collector/sources.json` lists the sources. The pilot covers Fortinet PSIRT RSS and Chrome Releases Atom.

## What a receipt states, per source and axis

- `head_retrieved_at` is when the head page was actually received.
- `oldest_proven` is the oldest time reached by a contiguous chain of pages from that head. The rows must be newest-first, consecutive pages must share an ID or be strictly older, and an equal timestamp at a page boundary without a shared ID is a gap.
- `blocker` is the first reason the chain stopped, or `null`.

A monitoring window `[S, head_retrieved_at]` is closed on an axis only when `blocker` is `null` and `oldest_proven` is earlier than `S` minus the overlap. The monitoring task makes that decision, not the collector.

Only HTTPS feed endpoints in the Fortinet/Chrome pilot and their named Chrome feed redirect are accepted. Raw storage is limited to successfully parsed public feed responses no larger than 2 MiB. An HTTP header or Git commit timestamp does not by itself authenticate freshness or close an axis.

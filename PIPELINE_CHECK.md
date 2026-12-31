# QRakshak pipeline and execution check

The original demo completed and all 139 original tests passed in 15.39 s.
After adding model preloading, all 153 tests passed in 35.23 s. All three additional
API consistency checks passed after the VPN fix. The timing table shows the original
baseline and follow-up benchmarks for model startup and duplicate ingestion.

## Detection checks against V2

All **160 tests passed** in 41.27 s in an isolated project copy. The original V2
archive, model, vectorizer, rule registries and sample data were unchanged.
The tests transform existing examples in memory. No new training data was added.

| Check | V2 | Current |
| --- | ---: | ---: |
| Encoded variants preserving all credential keywords | 25/39 | 39/39 |
| Originally HIGH URLs retaining HIGH after encoding | 11/12 | 12/12 |
| Case-changed short codes correctly routed to review | 0/6 | 6/6 |
| Short links with added user information routed to review | 0/6 | 6/6 |
| Sample 07 displayed link mismatch marked for review | No | Yes |

All 50 unmodified fixture responses matched V2 except for timestamps. For the
39 applicable URL cases, encoding path and query letters preserved the ML probability,
rule score, final score, risk level and review flag. All 27 originally LOW cases
in this group remained LOW. The tests also cover a brand reference without
independent credential evidence and a repeated destination with conflicting HTML text.

These checks measure consistency and specific rule behavior. The saved **87.61%**
accuracy is from the historical standalone classifier evaluation. An independent
change in real-world precision or recall cannot be inferred from these checks.

## Findings

| Priority | Observed behavior | Recommended change |
| --- | --- | --- |
| Fixed | A login alert with no supplied ID now produces one computed match and one stored match. | The API and SQLite payload now include the generated ID. Older rows recover their key on read. Rerun correlation to save previously skipped matches. |
| Fixed | Replacing an alert with a normal login using the same ID now yields zero computed and zero stored matches. | Corrections remove affected pairs immediately. Full runs replace all stored pairs atomically. Rerun once to remove any stale rows from earlier versions. |
| Fixed | The 14 sample logins now produce one VPN review with either CSV strings or JSON booleans. Previously the strings triggered 14 reviews. | Module C checks for explicit affirmative values across the three VPN fields. Known-device location changes still trigger independent reviews. |

The extra checks use independent in-memory API instances. They compare the run response with
`GET /api/correlations?only_possible=true` and exercise the CSV string representation used by the existing API test.

## Demo results

One fresh CLI process took **13.60 s** including startup, model loading and SQLite writes.
The 19 sample files yielded 18 new emails, one duplicate and zero errors. Six new samples
were high risk. The demo added one synthetic high-risk email to exercise correlation.
SQLite held 19 emails (7 high, 7 medium, 5 low) and 17 URL analyses. The integrity check
returned OK and the foreign key check returned no violations.

Of 14 logins, six triggered alerts. Five of six candidate pairs matched the 72-hour window,
including the 72-hour case and excluding the 73-hour case. The timeline had 65 events,
62 with valid timestamps and three without. These are sample results, not a measure of
real-world detection accuracy.

## Timings

Local Windows runs used Python 3.14.4 and scikit-learn 1.9.1. Timings are wall-clock
measurements inside the execution sandbox. The test suite ran outside it after Windows
denied pytest access to its temporary directory. API measurements use FastAPI TestClient
in process, with one request at a time. They exclude network and browser latency.

| Stage | Median | Sample |
| --- | ---: | --- |
| Integration imports and in-memory service setup | 2.44 s | 3 fresh Python processes |
| First direct service URL after setup, lazy loading | 5.67 s | 3 fresh Python processes, range 5.32–6.31 s |
| FastAPI startup after imports with preloading | 5.87 s | 3 fresh Python processes, range 5.17–6.23 s |
| First URL API request after preloading | 11.27 ms | 3 fresh Python processes, range 11.24–16.70 ms |
| Warm URL scoring | 4.09 ms | 225 calls across 45 valid fixtures, p95 7.95 ms |
| Warm URL API | 12.72 ms | 135 calls across the same fixtures, p95 18.64 ms |
| Ingest 19 sample files | 3.73 s | 3 fresh disk databases, warm model, about 5.1 files/s |
| Repeat the same 19 files before the fix | 3.47 s | 3 runs, all detected as duplicates |
| Repeat the same 19 files after the fix | 14.91 ms | 14.91, 18.93 and 13.09 ms, all 19 duplicates each time |
| Analyze and store 14 logins | 89.0 ms | 3 runs including CSV reads and baseline |
| Correlate stored events | 9.71 ms | 3 runs with the synthetic email added |
| Build timeline | 5.12 ms | 3 runs |
| Login analytics | 0.69 ms | 3 runs |

**Startup and predictions.** Before preloading, a single fresh FastAPI run took 65 ms
to start after imports and 5.72 s for its first URL request. The worker now pays the
loading cost at startup. Both artifact files retained their original SHA-256 hashes.
All 50 API responses (45 valid inputs and five invalid inputs) matched before and
after the change, excluding timestamps. A six-thread replay also matched. This
checks prediction consistency on the fixtures. It does not remeasure accuracy on
the original labeled test set.

**Attachments and duplicates.** Across the three batches, the multiple-attachment email
and two PDF samples accounted for about 78% of total ingestion time. Their individual
medians were 1.99 s, 639 ms and 418 ms. Ingestion now checks the raw file digest
before attachment decoding and URL analysis. The median repeat batch time fell
by 99.6%. First ingestion still runs the full analysis and took a median of 4.14 s
in the follow-up benchmark. An additional test sent eight copies to one service
from four threads and verified a single analysis.

**Scaling.** In-memory correlation with one high-risk email and one alert per distinct
user took 13.0 ms for 100 users, 198 ms for 500 and 671 ms for 1,000 (three-run medians).
The nested loops in `integration/pipeline.py:340–346` scan every login for each high-risk
email. Group alerts by normalized user first, preserving within-user order and time checks.
These synthetic results exclude database reads and writes.

## Reproduce

From the project root, with dependencies installed, run the following in PowerShell.
The benchmark uses temporary databases and removes them on close. The optional API
check exits with status 1 if it detects a mismatch. The demo leaves its own new
database in the pytest cache for inspection.

```powershell
python -m pytest -q --durations=12
python -m integration.cli demo --db ".pytest_cache/demo-$([guid]::NewGuid()).db"
python benchmark_pipeline.py
python benchmark_pipeline.py --startup
python benchmark_pipeline.py --check-api
```

Run the startup command in three separate processes to compare first-call timings.
The concurrent replay checked correctness only. Sustained throughput was not measured.

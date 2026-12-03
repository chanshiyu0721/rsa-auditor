# CBOM benchmark

Run from the repository root with the project installed. Use the optional parsers to reproduce coverage across all fixture languages.

```sh
python -m pip install -e ".[parsers]"
python benchmarks/run_benchmark.py
python benchmarks/run_benchmark.py --json
```

The benchmark scans bundled synthetic fixtures with the normal project scanner and validates the resulting CycloneDX CBOM. It generates a public X.509 certificate locally for each run and keeps its private key in memory. It copies the labeled files to a temporary directory and removes the directory after the scan. No report or audit cache is stored.

[Ground truth](ground_truth.yaml) contains manually labeled inventory occurrences and negative-file tests. Each inventory occurrence uses the exact relative path, 1-based source line and normalized asset name. Precision, recall and F1 compare discovered and expected occurrence sets. A generic algorithm reported in place of a more specific labeled algorithm counts as both an unexpected detection and a miss. Role accuracy uses every positive label as its denominator, and action accuracy uses every positive label with an explicit action. Misses count against both denominators when applicable.

The false positive rate is the fraction of negative files that fail their assigned criterion.

- *No detection* fails if the scanner emits any finding for the file.
- *No classical alert* fails if a production finding for a classical public-key asset triggers a non-ignored P0 or P1 audit decision. A test fixture or upgraded hybrid configuration can still have a correct positive inventory label.

The report lists misses, unexpected detections, negative-case false alarms and classification errors. Timing combines scanner and auditor wall time, with separate stage times, average milliseconds per corpus file and a linear normalization per 10,000 corpus lines. Timing excludes fixture and certificate generation, CBOM validation, and metric calculation. Parser modes and skipped files accompany the results. The small corpus represents a controlled comparison, so use a larger sample to measure production throughput.

To compare the locally computed classifications with model-assisted classifications on the same corpus, install the optional model client and configure an API provider. Only this explicit option allows provider requests with redacted synthetic evidence. The default Markdown output includes both modes and the percentage-point changes in their metrics. Use JSON for structured classification changes and request counts. Request counts include the initial attempts and Chat Completions repairs. Runs use an empty in-memory cache.

```sh
python -m pip install -e ".[parsers,llm]"
python benchmarks/run_benchmark.py --with-llm
python benchmarks/run_benchmark.py --with-llm --json
```

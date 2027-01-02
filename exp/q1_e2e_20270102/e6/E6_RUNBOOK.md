# Q1-E6 Runbook

`generate_audit.py` reads only committed E3, E4 and E5 artefacts and their
SHA-256 values. It creates the five B2 items, a 26-row Guide-C coverage split,
the machine-readable audit report, Markdown report, regulatory mapping, and
source manifest. It regenerates the deterministic summary twice and flips one
byte in a report copy to verify tamper detection.

```text
python e6/run_e6.py
```

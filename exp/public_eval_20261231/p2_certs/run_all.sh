#!/usr/bin/env bash
# E4-P2 reproduction script.
# Raw CCADB CSVs are NOT committed (CDLA-Permissive-2.0 + repo size); download them first:
#
#   mkdir -p /workspace/tmp/e4p2_certs
#   curl -sS -o /workspace/tmp/e4p2_certs/ccadb_AllCertificatePEMs_2010s.csv \
#     "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010"
#   curl -sS -o /workspace/tmp/e4p2_certs/ccadb_AllCertificateRecordsV5.csv \
#     "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5"
#
# Expected SHA-256: PEM CSV 30f6c8db28e7df5bc32dcce30cbec87d4e560b1822da2990622b29f6a6a5f095 (9,882,790 bytes, 4,759 rows)
#                   V5  CSV 127f8807191164411ca34fab8fc61e3465dd4015668f9d742d60061533bf8f4b (11,637,177 bytes, 10,507 rows)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PEM_CSV="${PEM_CSV:-/workspace/tmp/e4p2_certs/ccadb_AllCertificatePEMs_2010s.csv}"
V5_CSV="${V5_CSV:-/workspace/tmp/e4p2_certs/ccadb_AllCertificateRecordsV5.csv}"

cd "$REPO"
python3 "$HERE/run_p2_certs.py"      --csv "$PEM_CSV" --out "$HERE/results.json"
python3 "$HERE/crosscheck_openssl.py" --csv "$PEM_CSV" --out "$HERE/crosscheck_openssl.json"
python3 "$HERE/crosscheck_ccadb_v5.py" --pem-csv "$PEM_CSV" --v5-csv "$V5_CSV" --out "$HERE/crosscheck_ccadb_v5.json"

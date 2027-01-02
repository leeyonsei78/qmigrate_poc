# Q1-E5 Runbook

This run executes the frozen Guide-C target in §4.5 of the Q1 protocol.

The Docker image installs SoftHSM2 and the pinned `python-pkcs11` binding. The
harness initializes a throwaway token, performs a real AES object operation,
then runs the six-state finite model checker, three rotation drills under a
hashing load, one compromise drill, the DTS-2 negative control, and AUD-1
hash-chain verification with a one-byte-equivalent event mutation.

```text
python e5/run_e5_docker.py
```

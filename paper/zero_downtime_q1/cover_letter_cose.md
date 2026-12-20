Dear Editors,

I am pleased to submit the manuscript "Zero-downtime, rollback-safe key transition for live enterprise databases and HSMs" for consideration as a Full Length Article in Computers & Security (subscription model).

The paper addresses the operational barrier to cryptographic key transition in live enterprise databases — an information-systems and security-management problem rather than an algorithm-design one. We formalize a five-state transition machine (S0–S4) with executable guards, rollback edges, an epoch-seal digest, five safety invariants, and three liveness conditions; implement the Q-Migrate v2 engine over PostgreSQL 16 and a PKCS#11/SoftHSM2 key store; and evaluate it across five repeated full-profile runs. The evaluation reports zero-error live traffic during backfill, fault-injected rollback with RPO = 0, bounded exhaustive checking against the production guards, and an empirical redefinition of where HSM residency places the bottleneck.

The manuscript fits Computers & Security because it treats the safety and auditability of a security-critical transition as a system-level, operational problem. To our knowledge, it is the first treatment that ties an executable state machine, crash-recovery guarantees, and HSM residency measurements for live database key transition into a single, reproducible artifact. All code, data, and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc (branch exp/zero-downtime-q1).

We declare the following:

- This manuscript is original, is not published elsewhere, and is not under consideration by another journal.
- A companion manuscript on tiered re-wrapping and on-chain crypto-shredding for long-term records is under review at another journal. It addresses scheduling and on-chain registry design; the present manuscript addresses online state transitions and rollback in live databases, with no overlapping results.
- The author has prepared a business plan for a commercial version of the described engine (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.
- This research received no specific funding.
- As an independent researcher, I have no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com

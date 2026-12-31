#!/usr/bin/env python3
"""Pre-registered repository-stratified sampling rule (E4-P1f / held-out v3 protocol).

Written BEFORE any held-out v3 sample was drawn.  The rule caps how much of a sample a
single repository may contribute so that one repository cannot dominate the precision or
recall estimate (E4-P1e held-out v2: one repository supplied 45 of the 100 precision
sample items and 27 of the 30 FP).

Rule (identical for precision occurrences and recall pool files)
--------------------------------------------------------------
* population : items in a fixed deterministic order (occurrences sorted by
               (repo, file, line, rule_id); recall pool files sorted by (repo, path)).
* sample size: ``n = min(100, len(population))``.
* repository cap: ``cap = max(1, ceil(0.20 * n))`` items per repository
  (n = 100 -> cap = 20 items, i.e. at most 20% of the sample from one repository).
* draw        : ``rng = random.Random(seed)``; ``remaining = list(range(N))``;
  while ``len(selected) < n`` and ``remaining`` is not empty:
      ``j = rng.randrange(len(remaining))``; ``i = remaining[j]``; ``repo = repo_of(i)``
      if ``counts[repo] >= cap``:  # repository is full -> its remaining items are removed
          ``remaining = [k for k in remaining if repo_of(k) != repo]``   (reassigned to other repos)
      else: accept ``i``; ``counts[repo] += 1``; ``remaining.pop(j)``
* output      : the accepted population indices, sorted ascending (for numbering).

If the total capacity ``sum_repo min(count_repo, cap)`` is below ``n`` the sample is smaller
than ``n``; the effective sample size is reported.

Seeds for the next held-out evaluation (hold-out v3): precision 20270301, recall 20270302.
"""
from __future__ import annotations

import math
import random
from collections import Counter
from typing import Callable, Iterable, Sequence, TypeVar

T = TypeVar("T")

SAMPLE_N = 100
CAP_FRACTION = 0.20
SEED_PRECISION_V3 = 20270301
SEED_RECALL_V3 = 20270302

STRATIFIED_DRAW_DESCRIPTION = (
    "repository-stratified draw with a per-repository cap of ceil(0.20 * n) items "
    "(n=100 -> at most 20 items per repository); random.Random(seed).randrange over the "
    "shrinking remaining-index list; a repository that reaches the cap is removed from the "
    "remaining pool and its share is reassigned to other repositories; selected indices are "
    "returned sorted ascending"
)


def repo_cap(n: int, cap_fraction: float = CAP_FRACTION) -> int:
    return max(1, math.ceil(cap_fraction * n))


def stratified_sample(
    items: Sequence[T],
    repo_of: Callable[[T], str],
    seed: int,
    n: int = SAMPLE_N,
    cap_fraction: float = CAP_FRACTION,
) -> dict:
    """Draw the pre-registered repository-stratified sample.

    Returns ``{"seed", "population_size", "requested", "sample_size", "cap",
    "selected_indices" (sorted), "per_repo_counts", "capacity"}``.
    """
    pop = list(items)
    total = len(pop)
    k = min(n, total)
    cap = repo_cap(k, cap_fraction) if k else 0
    rng = random.Random(seed)
    remaining = list(range(total))
    counts: Counter = Counter()
    selected: list[int] = []
    capacity = sum(min(c, cap) for c in Counter(repo_of(x) for x in pop).values()) if k else 0
    while len(selected) < k and remaining:
        j = rng.randrange(len(remaining))
        idx = remaining[j]
        repo = repo_of(pop[idx])
        if counts[repo] >= cap:
            remaining = [x for x in remaining if repo_of(pop[x]) != repo]
            continue
        selected.append(idx)
        counts[repo] += 1
        remaining.pop(j)
    selected.sort()
    return {
        "seed": seed,
        "population_size": total,
        "requested": n,
        "sample_size": len(selected),
        "cap_fraction": cap_fraction,
        "cap": cap,
        "capacity": capacity,
        "per_repo_counts": dict(sorted(counts.items())),
        "selected_indices": selected,
        "draw": STRATIFIED_DRAW_DESCRIPTION,
    }


def stratified_precision_sample(occurrences: Iterable[dict], seed: int, n: int = SAMPLE_N) -> dict:
    """Stratified sample over scanner occurrences (repo, file, line, rule_id)."""
    occ = sorted(occurrences, key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    res = stratified_sample(occ, lambda o: o["repo"], seed, n)
    res["selected_records"] = [occ[i] for i in res["selected_indices"]]
    return res


def stratified_recall_sample(pool: Iterable[tuple[str, str]], seed: int, n: int = SAMPLE_N) -> dict:
    """Stratified sample over recall pool files (repo, path)."""
    files = sorted(pool)
    res = stratified_sample(files, lambda t: t[0], seed, n)
    res["selected_files"] = [files[i] for i in res["selected_indices"]]
    return res

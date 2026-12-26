# Experiment notes

The baseline is [SHRINCS draft 0.2.0](https://github.com/SHRINCS/shrincs-bip/blob/f1af5a76edaec3dc7330bad2a237c08b0f78fc1b/SHRINCS.md), commit `f1af5a76edaec3dc7330bad2a237c08b0f78fc1b`. The external reference implementation has SHA-256 digest `ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead`.

## Tree profiles

Each profile represents exactly 256 leaves. The local profile IDs 2 through 7 have no protocol assignment. The reference signer and key generator support only the two draft profiles. The draft recommends those two profiles for security and privacy. A custom shape would require review, a stable identifier, reliable counters, deterministic backup semantics and clear domain separation.

[model.py](model.py) uses the draft leaf order for UXMSS. All other profiles use canonical binary prefix codes in nondecreasing depth order. Powers of two in the formulas refer to tree capacity.

| ID | Leaf depths in order |
|---|---|
| 0 | 1 through 255, followed by one more 255 |
| 1 | 256 leaves at depth 8 |
| 2 to 5 | Set r = ID − 1. Use depths 1 through r, then r leaves at depth r + 7, then 256 − 2r leaves at depth r + 8. |
| 6 | Depth 1 for the first leaf, then $3+\lceil\log_2 i\rceil$ for one-based ranks 2 through 256. |
| 7 | 15 leaves at depth 4, one at 5, 16 at 12 and 224 at 13. |

For profile 6, each of the eight groups with equal depth after the first leaf uses 1/16 of the tree. Combined with the first leaf, these exhaust exactly one tree. The additive overhead of three levels above $\lceil\log_2 i\rceil$ for ranks $i\ge2$ is minimax when the first depth must be 1. A maximum overhead of two would consume at least 1/8 for each of the eight groups, leaving no room for that first leaf.

Among the eight profiles, the lowest total byte cost through use *n* belongs to profile 0 for 1–7 uses, 7 for 8–23, 6 for 24–63 and 1 for 64–256. Ties go to the lowest ID. These ranges depend on the 256-leaf constraint and on the profiles tested. They do not predict how often a real wallet will sign. No address reuse is recommended.

[reference_checks.py](reference_checks.py) builds the trees using the pinned reference primitives. For profiles 0 and 1, it compares the root with a reference key generation and uses the reference signer directly for five positions each. It assembles the other signatures from reference components. Every original and every reconstructed signature is checked with the unchanged reference verifier.

## Storage only

### One externally framed record

Let $b=\min(32,d)$, $i$ be the leaf index, and $t$ the two-byte WOTS+C counter. The latter is distinct from the wallet's durable signing state. Combine the two fields as $q=t2^b+i$ and encode the integer in minimal unsigned big-endian bytes, using the empty string for zero. The packed record contains the 16-byte randomizer, this integer, 512 bytes of chain values and the original authentication path.

For packed length $L$, dividing $L-528$ by 16 gives depth as the quotient and the integer width as the remainder. The latter is at most six bytes. The decoder rejects redundant leading zeros and out-of-range values. A stateless record has the distinct length 5,776 after dropping its constant indicator. Any cost of providing external record boundaries must be accounted for separately.

### A batch under one key

The stateful format assumes a known ordered list of messages, one key and context, consecutive leaf positions, and an agreed profile. Its four-byte header contains the format ID, profile, starting position and count minus one. For $k$ signatures and $F$ sibling nodes outside the union of their paths, the size in bytes is $4+530k+16F$. The decoder reconstructs internal nodes from the messages and signature components, restores each original signature, and verifies it. The individual record packing above is a separate experiment.

The stateless format deduplicates matching values by tree position in ordinary deterministic signatures. It does not choose randomizers to force shared paths. When two values at one position disagree, the encoder rejects the batch. The expected number of occupied positions among $N$ equally likely positions after $k$ independent draws is $N(1-(1-1/N)^k)$. Applying this occupancy model to each layer produces a model mean, distinct from any one observed sample.

| Records from position zero | Raw bytes | Batch bytes | Saved |
|---|---:|---:|---:|
| First 16, profile 1 | 10,560 | 8,548 | 19.05% |
| First 16, profile 7 | 9,552 | 8,500 | 11.01% |
| All 256, profile 1 | 168,960 | 135,684 | 19.69% |
| 16 stateless records | 92,432 | 91,714 | 0.78% |

Grouping, indexing and transaction associations outside the batch are excluded. Results apply to these storage records only. For related work on grouped stateless certificates and alternative layers, see the [Delving Bitcoin discussion](https://delvingbitcoin.org/t/reducing-the-stateless-shrincs-signature-size-constructions-trade-offs-and-open-research/3454).

## Constant-sum digit model

[constant_sum.py](constant_sum.py) applies an existing idea from [Zhang, Cui and Yu, CRYPTO 2023](https://eprint.iacr.org/2023/850) to byte accounting. For $m$ digits in base $b$, let $s=\lfloor m(b-1)/2\rfloor$. The coefficient of $x^s$ in $(1+x+\dots+x^{b-1})^m$ counts the words of sum $s$. The script computes it by inclusion-exclusion and checks it by convolution. It tests a reversible ranking of these words on a 128-bit input space. Codeword count alone establishes no cryptographic security level.

The following hypothetical sizes assume 16 bytes per chain value and the same authentication paths as in the draft. The model assumes a direct mapping in place of the two-byte stateful WOTS+C counter. On the stateless side, it substitutes $m$ values for 35 per layer at five layers while keeping the 2,240-byte FORS component unchanged. This gives $34+16m$ bytes at depth 1, $146+16m$ at depth 8 and $2977+80m$ statelessly.

| Digits | Base | Depth 1 | Depth 8 | Stateless | Full chain steps per set |
|---:|---:|---:|---:|---:|---:|
| Draft baseline | 16 | 548 | 660 | 5,777 | 480 stateful or 525 stateless |
| 30 | 23 | 514 | 626 | 5,377 | 660 |
| 27 | 32 | 466 | 578 | 5,137 | 837 |
| 23 | 60 | 402 | 514 | 4,817 | 1,357 |

Full chain steps count $m(b-1)$ operations across one complete set of chains. This is a work proxy, not a timing measurement. The last row would require about 2.83 times the baseline stateful full-chain work. All alternative rows are arithmetic estimates. They require a separate algorithm specification, security analysis, resource limits and implementation benchmarks before any deployment consideration. The unchanged verifier tests in the README apply only to the tree and storage experiments.

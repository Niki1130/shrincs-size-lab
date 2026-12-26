# SHRINCS size lab

How much space does it cost to keep 240 spare signing leaves when a key is expected to sign 16 times?

**One extra byte per signature on average over the first 16 uses.** In the [BIP 363 draft](https://github.com/bitcoin/bips/pull/2407), a balanced tree with 16 leaves costs 596 bytes per signature. A 256-leaf tree can achieve **597 bytes** over the same first 16 uses. After that, the price rises to 725 or 741 bytes per signature. The [short proof](#why-597-bytes-is-the-minimum) gives the assumptions behind this result.

This is an independent, AI-assisted experiment with the [SHRINCS draft v0.2.0](https://github.com/SHRINCS/shrincs-bip/blob/f1af5a76edaec3dc7330bad2a237c08b0f78fc1b/SHRINCS.md). It makes no claim of novelty or endorsement by the SHRINCS working group. **All test seeds are public. Never use them for funds.** The scripts implement no durable wallet state management.

## Compare the same 256-leaf budget

The first five numeric columns show the **mean raw signature size in bytes** over the first *n* leaves used by a single key. The last column gives the largest individual signature. A wallet must choose the shape at key generation. Here the signer consumes the leaves in order, without skipping any.

| Profile | First use | First 4 | First 16 | First 32 | All 256 | Maximum |
|---|---:|---:|---:|---:|---:|---:|
| 0 · Draft UXMSS, depth 255 | 548 | 572 | 668.50 | 797.50 | 2,590.75 | 4,615 |
| 1 · Draft BXMSS, depth 8 | 660 | 660 | 660 | 660 | **660** | **660** |
| 5 · Four shallow leaves first | 548 | 572 | 682.75 | 703.88 | 722.36 | 725 |
| 6 · Logarithmic depths | 548 | 592 | 627 | **643.50** | 692.81 | 709 |
| 7 · Reserve after 16 | 596 | 596 | **597** | 661 | 731 | 741 |

A payment using a fresh key gets little benefit from optimizing the 16th signature. UXMSS already gives a 548-byte first signature. Over all 256 uses, profile 7 costs 18,176 bytes more than BXMSS. The model counts signature bytes only. Transaction headers, public keys, scripts, fees, signing time and wallet memory are outside this comparison.

## Why 597 bytes is the minimum

For depth $d$ between 1 and 255, the draft's stateful signature size is

$$
L(d)=531+16d+\left\lceil\frac{\min(d,32)}{8}\right\rceil.
$$

The 531 fixed bytes cover a one-byte indicator, a 16-byte randomizer, a two-byte WOTS+C counter and 32 chain values of 16 bytes each. The rest holds the authentication path and leaf index.

For any 16 leaves in a binary prefix tree with at least one additional leaf, Kraft's inequality gives $\sum_{i=1}^{16}2^{-d_i}<1$. By convexity, $16\cdot2^{-\bar d}\leq\sum_i 2^{-d_i}$. The mean depth must therefore exceed 4. The sum of the 16 integer depths must be at least 65, and each signature uses at least one index byte. This gives a lower bound of $532+16\cdot65/16=597$ bytes per signature on average.

Profile 7 attains it. Use 15 leaves at depth 4 and one at depth 5. The remaining subtree at depth 5 fits 16 leaves at depth 12 and 224 at depth 13. The first 16 cost $(15\cdot596+612)/16=597$ bytes on average. This optimum concerns the first 16 raw stateful signatures with reserve capacity in the draft's binary tree format.

## Reproduce the results

The scripts use the Python standard library. The recorded run used Python 3.15.2. From the repository root, run the two offline models first.

```sh
python3 model.py
python3 constant_sum.py
```

For the optional interoperability tests, [inspect the pinned reference code](https://github.com/SHRINCS/shrincs-bip/blob/f1af5a76edaec3dc7330bad2a237c08b0f78fc1b/impl/shrincs.py). The fetch script downloads that single file and checks its SHA-256 digest. The second command checks the digest again, imports the file and generates deterministic examples locally. This pure Python run can take several minutes.

```sh
python3 fetch_reference.py
python3 reference_checks.py
```

See [the recorded output](results.txt) and [the experiment notes](NOTES.md).

| Experiment | What was checked |
|---|---|
| FXMSS profiles | The unchanged draft verifier accepted all 2,048 stateful signatures across eight trees. |
| Stateless path | The same verifier accepted 16 deterministic stateless signatures. |
| Storage formats | 88 stateful and 4 stateless batches reconstructed byte for byte. All 204 malformed-batch checks passed. |
| Alternative constant-sum coding | 6,144 rank round trips, plus exhaustive checks of 810 small codewords. Only the numerical encoding was tested. |

The custom profiles need signer-side support. Acceptance by one verifier establishes a compatibility observation, not a security proof. The storage formats change no Bitcoin consensus rules and imply no automatic fee savings. The alternate coding experiment produces no signatures.

## Review questions

- In which workloads is a 16-use prefix with 240 reserve leaves worth the higher cost after the 16th use?
- How often do skipped counters, device recovery or backup policies change the preferred tree?
- Does the public path-length pattern reveal enough about a wallet to outweigh the storage savings?

**Disclosure.** OpenAI ChatGPT/Codex generated the analysis, code and documentation at the repository owner's request and ran the reported checks. Independent reproduction and review are welcome. The project is unaudited.

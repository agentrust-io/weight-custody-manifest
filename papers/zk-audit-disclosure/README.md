# What do public release reports disclose?

This CPU-only experiment compares two redistributable synthetic affine functions
on four fixed inputs. They are tiny illustrative release fixtures, **not trained
AI models**. No proof engine, model weights, network, hardware or WCM release is
required. A proof may hide its witness while its public fields identify the release.

## Run and reproduce

From this directory:

```console
python generate.py --check
python benchmark.py synthetic.json
```

From the repository's `python/` directory, run
`python -m pytest tests/test_zk_disclosure_research.py`. Normal SDK CI collects
these source-tree research tests; they skip in a standalone SDK distribution
where the research directory is absent. Regeneration uses exact decimal affine
arithmetic and round-half-even to two decimal places. Source release fixtures,
raw reports, projected views and all results are retained in this directory.

| Public view | Distinguishable inputs | Fraction | Identification accuracy |
| --- | ---: | ---: | ---: |
| Exact score pair | 4/4 | 100% | 100% |
| First rounded field | 2/4 | 50% | 75% |
| Second rounded field | 2/4 | 50% | 75% |
| Joined rounded fields | 3/4 | 75% | 87.5% |
| Shared policy label only | 0/4 | 0% | 50% |
| Exact release-file SHA-256 | 4/4 | 100% | 100% |

The joined view distinguishes more inputs than either rounded field alone. The
policy-only view loses release identity in this experiment, but also loses the
ability to identify which release or output was reviewed. A constant label does
not establish policy satisfaction, authorization, proof validity or authenticity.
Publishing a release digest identifies the release when the reviewer has both
candidate reference files; hashing an identifier is not anonymization.

## Declared observer and public-view schema

The observer knows the request and both candidate reports for that input. Each
release has independent prior probability 1/2; the four inputs have equal weight.
Exact matching identifies a release on a differing public view. On a tie, the
observer guesses uniformly. For N inputs and C ties, distinguishability is
(N-C)/N and expected identification accuracy is (N-C/2)/N. The output preserves
exact integer numerators and denominators as well as decimal summaries. Repeating
these deterministic comparisons does not produce independent statistical trials.

`synthetic.json` enumerates every available field and every chosen public view.
Values are strings in their final published form; formatting is part of the view.
The complete fixture includes ground truth and every comparison field for
reproduction. It is **not** a minimized report to publish for a secret release.
Only `public_views` projected for the chosen view represent that observer's input.
The scorer rejects unknown fields, duplicate names, missing fields and unsupported
assumptions rather than silently guessing a privacy experiment.

These results are conditional on these two functions, inputs and observer. They
are not a privacy certification, differential privacy guarantee, full-model
weight recovery estimate or result for Qwen, Saif or any other trained model.
Real releases need a separately reviewed corpus and disclosure policy. Links,
audience, timing, policy/set size, repeated observations and external context can
provide additional identification information outside this experiment.

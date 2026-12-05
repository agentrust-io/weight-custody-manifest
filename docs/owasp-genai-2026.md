# OWASP GenAI 2026 and model artifact integrity

A model consumer can verify the publisher's signature and check that the signed files match the release named in its custody manifest. The examples below show what those checks contribute to two risks in the [2026 OWASP Top 10 for LLM Applications](https://genai.owasp.org/top-10-for-llm-applications-2026/).

| Risk and decision | Evidence in this repository | Remaining question |
| --- | --- | --- |
| [LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/). Did we receive the approved release? | A valid publisher signature on a second release still fails the original manifest's resource-digest check. Changing a file after signing fails signature verification. | The consumer must establish publisher trust and verify the joint manifest separately. |
| [LLM05:2026 Data and Model Poisoning](https://genai.owasp.org/llm2026/llm052026-data-and-model-poisoning/). What can a content check tell us about behavior? | The signature and resource digest of a harmless toy threshold model both verify. Its classifier still gives the wrong label for a documented evaluation input. | Training-data provenance, detection of poisoning and behavioral qualification require separate evidence. A failed behavior check alone cannot establish poisoning. |

The tests generate disposable local fixture keys. The toy model is a number stored in a file and its prediction is a numeric comparison. It requires no download or model server.

## Run the examples

In the repository's existing development environment with the `model-signing` extra installed, run from `python/`:

```shell
python -m pytest -q tests/test_owasp_control_examples.py tests/test_provenance.py
```

Both publisher-signature examples should run. If `model-signing` is unavailable the provenance tests that perform these checks are skipped. A skipped case supplies no evidence for that check.

The [machine-readable control index](assets/owasp-genai-2026.json) pins the edition, scope and pytest identifiers for each case. For key selection and the difference between the model-signing resource digest and WCM's weights hash, see [OpenSSF Model Signing interoperability](oms-interoperability.md). This WCM example makes no assertion of OWASP validation or application-wide security coverage.

Primary OWASP pages above were checked on 2026-12-04. This is the 2026 edition; the 2025 numbering is different. The WCM mapping and synthetic fixtures are original Apache-2.0 material; OWASP titles and links are attributed, and no source prose or guide is redistributed (OWASP site content is CC BY-SA 4.0).

The retained input fixtures live in `python/tests/fixtures/owasp-controls/`. The integrity-only report explicitly leaves `behavioral_safety` and `training_data` unevaluated. The numeric comparison is a separately labeled evaluator simulation, not a safety evaluation or poisoning detector. No live hardware is exercised.

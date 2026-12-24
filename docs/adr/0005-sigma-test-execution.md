# ADR 0005. Sigma tests run through the pySigma SQLite backend

Status: accepted
Date: 2026-12-24

## Context

Stage 5 needs every Sigma rule to be checked against its positive and negative samples in CI.
pySigma parses and converts rules but does not evaluate events. The options were an own matcher over
the parsed rule, or conversion to a query that a real engine executes.

## Decision

`tests/run_tests.py` converts each rule with `pySigma-backend-sqlite` and runs the query against a
one-row in-memory SQLite table built from the sample. No own implementation of Sigma logic is needed.
Version 2.0.0 is pinned: it accepts the pinned pySigma 1.5.1, while 2.1.0 and later require pySigma 2.

A trial run on 2026-12-24 with the six rules gave the expected result on every sample and showed what
the test harness has to add:

- `|re` becomes `REGEXP`, which SQLite does not provide; the harness registers it with Python `re`.
- Exact values become `=`, which is case-sensitive by default, unlike Sigma; the columns use `COLLATE NOCASE`.
- `|re` and `|cased` stay case-sensitive.

## Consequences

- The tests show how the converted query treats the samples. They do not show how Wazuh, Splunk or
  Elasticsearch treat the same events; native Wazuh rules are tested separately.
- SQLite ignores case only for ASCII letters.
- A field absent from a sample is treated as empty, so a misspelled field name is caught only by a
  positive sample.

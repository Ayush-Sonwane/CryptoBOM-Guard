# Member 2 Test Plan

| Test ID | Test | Input | Expected result |
|---|---|---|---|
| RS-01 | Weak algorithm + sensitive data + long retention | MD5, high, 730 days | High/critical risk and reasons identify all dimensions |
| RS-02 | Modern algorithm + low sensitivity + short retention | AES-256, low, 30 days | Low risk |
| RS-03 | Unknown retention | retention_days=null | Medium retention score and explicit unknown reason |
| API-01 | Create run | POST /runs | HTTP 201 and unique run ID |
| API-02 | Add finding to valid run | POST /runs/{id}/findings | HTTP 201, stored finding and score |
| API-03 | Add finding to unknown run | nonexistent run ID | HTTP 404 |
| API-04 | Invalid source type | source_type=other | HTTP 400 |
| DB-01 | Reopen saved run | GET /runs/{id} after API restart | Previously saved findings still returned |
| TB-01 | Labeled samples | sample_findings.json | Finding and clean-control labels both present |

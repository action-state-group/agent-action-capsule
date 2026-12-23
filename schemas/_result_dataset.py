# SPDX-License-Identifier: BSD-3-Clause
"""The dataset plan and dataset the dataset fixtures of
generate_result_examples.py name by digest. Both are company-held and the
generator that built the dataset is not in this repository (#861), so their
values are written here.
"""
PLAN = {
    "header": {
        "contract_ref": "ec:example-org-daily-check:2026-09-01@1",
        "ir_version": "evidence-plan-ir-v0",
        "planner_id": "local:example-org-planner",
        "created_at": "2026-09-06T00:00:00Z",
        "replay_seed": "example-org-seed-1"
    },
    "nodes": [
        {
            "id": "population",
            "family": "traditional",
            "operator": "traditional.population",
            "inputs": [],
            "classification": "CLOUD_SAFE",
            "tier": "recomputed",
            "contract_ref": "ec:example-org-daily-check:2026-09-01@1",
            "params": {
                "book_id": "example-org",
                "through_seq": 8,
                "record_types": [
                    "example-event",
                    "example-run"
                ]
            }
        },
        {
            "id": "window",
            "family": "traditional",
            "operator": "traditional.window",
            "inputs": [
                {
                    "by": "node",
                    "node_id": "population"
                }
            ],
            "classification": "CLOUD_SAFE",
            "tier": "recomputed",
            "contract_ref": "ec:example-org-daily-check:2026-09-01@1",
            "params": {
                "field": "event_time_claim",
                "from": "2026-09-02",
                "to": "2026-09-04"
            }
        },
        {
            "id": "exclusions",
            "family": "traditional",
            "operator": "traditional.filter",
            "inputs": [
                {
                    "by": "node",
                    "node_id": "window"
                }
            ],
            "classification": "CLOUD_SAFE",
            "tier": "recomputed",
            "contract_ref": "ec:example-org-daily-check:2026-09-01@1",
            "params": {
                "where": [
                    {
                        "field": "subject_ref",
                        "not_one_of": [
                            "example-org:excluded"
                        ]
                    }
                ]
            }
        }
    ]
}

DATASET = {
    "dataset_version": "evidence-dataset-v0",
    "plan_ref": {
        "digest_alg": "SHA-256",
        "digest": "9305d2b295051d7855091a473b954b2da22876729aa4bc45bf4bd89e70d754d7"
    },
    "rows": [
        {
            "seq": 2,
            "record_type": "example-run",
            "digest_alg": "SHA-256",
            "digest": "747ef35ee9a46902dcc8dfd2c02eb7812e74d302912e61755e5703965b748c67"
        },
        {
            "seq": 3,
            "record_type": "example-event",
            "digest_alg": "SHA-256",
            "digest": "417366efc53d26f74915099a856d660a08c9bd1f782814cab0e35453cec913e4"
        },
        {
            "seq": 5,
            "record_type": "example-run",
            "digest_alg": "SHA-256",
            "digest": "8c9aab483eedbfb700528e25b824f68fce00ae5d3cdd3012b1c24fe6dd1db736"
        },
        {
            "seq": 6,
            "record_type": "example-event",
            "digest_alg": "SHA-256",
            "digest": "fa8ca3bac1deb40bae3f0b9303b63bcb5cc54e4ac7d3f2cad94ea86941547642"
        }
    ]
}

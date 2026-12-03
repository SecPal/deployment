<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: MIT
-->

# Current workload evidence layers

## Operational status

The portable rootless workload evidence interfaces remain in source and are
covered by repository tests. The former Rocky GCP dispatcher wired those
interfaces after the independent host-admission step. Provisioning and
qualification dispatch were retired in [#395](https://github.com/SecPal/deployment/pull/395).
Original observations retain their exact source, target, run, attempt, and
host bindings. [Retained cloud recovery](rocky-cloud-qualification.md)

The disposable workload uses PostgreSQL 18 and a loopback HAProxy fixture. Workload
acceptance covers the scoped workload. Host admission, provider cleanup,
Managed Production Acceptance, and multi-provider qualification each have
their own evidence.

## Component interfaces

The collection interface is one self-contained streamable file,
`scripts/ci-cloud/collect-workload-evidence.py`. Its `COLLECTION_SURFACE` names
operations that observe Podman, systemd, processes, files, namespaces, and
runtime state. `normalize_quadlet_runtime` belongs to this surface: it performs
target-side systemd work despite its historical name. `NORMALIZATION_SURFACE`
names pure conversions of already observed representations. The declarations
are immutable mappings and have executable interface tests. Collection emits
bounded facts and a completeness marker; it does not emit a workload result or
failed-invariant list.

`schemas/ci-cloud-evidence.schema.json` owns structural shape and bounds.
`scripts/ci-cloud/workload-admission.py` owns workload conformance decisions.
Assembly calls that controller module after collection. The independent
validator loads the same module and recomputes the decision from the complete
document. Neither controller path accepts a target-reported workload result.

| Semantic concept               | Authoritative definition                                                                                                      | Consuming boundaries                                                               |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Roles and cardinality          | Collector `ROLES`, `GENERATED_LOGICAL_NAMES`, `ROLE_CONTRACTS`; controller admission evaluates exact census                   | Collector names, schema role/logical-name enums, assembly, validator               |
| Quadlet and generated identity | Collector `expected_unit_names` and `expected_generated_source`                                                               | Collection, named schema definitions, controller admission                         |
| Image identity and provenance  | Canonical integration image contract mirrored by collector `expected_image_identity`; existing image-contract agreement tests | Collection facts, schema digest shape, controller admission                        |
| Networks and bound ports       | Collector `ROLE_CONTRACTS` and `expected_gateway_port`; controller admission evaluates observed names/ports                   | Pure endpoint normalization, schema network/port definitions, controller admission |
| Execution and identity         | Collector `ROLE_CONTRACTS`, service-state and ID-map helpers                                                                  | Collection, normalization, schema container/ID-map facts, controller admission     |
| Mounts and tmpfs               | Collector `ROLE_CONTRACTS`, `expected_role_mounts`, `expected_role_tmpfs`                                                     | Pure mount/tmpfs normalization, schema, controller admission                       |
| Process census                 | Controller `exact_process_map` and the collector's named opaque-executable contract value                                     | Collection facts, named schema process fact/list, controller admission             |
| SELinux and seccomp            | Controller `selinux_labels_match` and current container invariant checks                                                      | Collection facts, schema container shape, controller admission                     |
| Cleanup ownership              | Collector role/network/volume names; controller cleanup inventory evaluation                                                  | Collection, named schema cleanup inventory, controller admission                   |
| Exact target revision          | Workflow target SHA, collector phase binding, controller `WORKLOAD_TARGET_BINDING`                                            | Named schema target SHA, assembly, independent validator                           |

`tests/ci-cloud-workload-layers.py` checks declared exports, schema agreement,
current positive representations, and rejection at the schema, validator, or
admission boundary. The existing workload suite remains the detailed behavior
contract.

## Current workload purity boundary

`workload-purity.py` checks the accepted #121 normalization export and the
frozen admission contract before the controller loads either workload module.
Closed import, imported-member, module-attribute, builtin, and global surfaces
cover the declared pure functions and their reachable local helpers. Python's
`symtable` determines which names are global across nested scopes and
comprehensions. The controller also scopes a Python audit hook to the actual
workload admission call; process, filesystem, network, and other audited system
capabilities produce named workload failures. Evidence reading and summary
writing occur outside that guarded call. Admission receives a private copy of
parsed facts; changing that copy is rejected without altering collected evidence.
Audited violations remain recorded even when admission catches their exception.
The static check runs before preflight imports workload modules. Static mutations
and adversarial controller tests run in repository preflight. The current #121 admission
decisions and workload invariants remain the authority for valid and invalid
evidence; no provider run is part of this purity check.

These controls protect against accidental architectural drift, reachable
impurity, capability growth, and boundary bypasses during normal development.
They are not a Python sandbox, a defense against a hostile committer who can
change both the checker and checked code, or a replacement for code review,
signed commits, and branch protection. PR #74 was a historical design reference
only; its superseded workload assumptions are not part of this contract.

## Independent host qualification

The current workload envelope contains trusted workflow identity, phase and
collection statuses, bounded normalization diagnostics, and independently
admitted workload observations. It does not claim host or production acceptance.
Earlier native Rocky host observations retain their own evidence contract.
[Retained Rocky host facts](architecture/production-host.md)

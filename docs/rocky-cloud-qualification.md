<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Retained Rocky cloud recovery

The [manual cleanup workflow](../.github/workflows/rocky-cloud-qualification.yml)
admits only destroy of exact retained GCP continuation state. It authenticates
protected-main control and the original verified source, run, attempt, and
profile before using the cleanup identity. Provider absence must be checked
independently of local state. Expiry permits cleanup of the original subject.

The three pinned OpenTofu roots in `infra/ci-cloud/`, the exact-owned
DigitalOcean and GCP janitors, the historical Rocky profile inputs, and
continuation schemas remain required until their recovery obligations are
independently discharged. This cleanup scope excludes the retained FCOS lab hosts.
[#538](https://github.com/SecPal/deployment/issues/538) owns retirement after
provider and recovery obligations are discharged.

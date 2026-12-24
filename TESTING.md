<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing — `mcp-dockerhub-lab`

Run all 6 Ground-Truth scenarios in serialized offline non-root Docker (`QA_MAX_CONCURRENT_CONTAINERS=1`):

```bash
./harness/run-lab.sh --json all
./harness/run-lab.sh --json clean
```

Zero-Footprint guarantee: after `./harness/run-lab.sh clean`, both `mcp-dockerhub-lab` and `../mcp-dockerhub-rest` keep zero tracked diffs and unchanged `scenarios/` SHA-256 checksums.

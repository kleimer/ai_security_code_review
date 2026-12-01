# Local validation
- 13 pytest tests passed (path/ID checks, normalization, masking, model output location validation, source opt-in, symlink result file rejection, API auth and request validation, mocked job-to-report flow).
- Python compileall passed; shell syntax checks passed; Compose YAML and JSON parsed; static assertions confirmed scanner network none, read-only root filesystems, no Docker socket and no OpenClaw published port.
- Not tested: Docker build and actual containers, real scanner CLI compatibility and rule coverage, SSH fetch from remote, provider authentication or model tool exposure. Follow deployment acceptance tests before production use.

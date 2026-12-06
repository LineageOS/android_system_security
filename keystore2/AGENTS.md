# Keystore2: Android Keystore Daemon

## Overview

`keystore2` is the daemon responsible for acting as a storage daemon for hardware-bound keys. It is primarily written in Rust and interacts with Keymint HALs. The keys themselves are wrapped with an encryption key that is only accessible in the secure hardware crypto engine accessible by the TEE.

## Key Directories

*   `src/`: Main source code (Rust).
    *   `src/keystore2_main.rs`: Entry point for the daemon.
    *   `src/database.rs`: Database management for keys.
*   `aconfig/`: Feature flag definitions.
*   `tests/`: Integration and unit tests.

## Guidance for Agents

### Build & Test

*   **Build**: Use the `build_sdk` tool to build the `keystore2` binary.
    ```bash
    build_sdk build '{"targets": ["keystore2"]}'
    ```
*   **Test**: Run tests via `atest keystore2_test` or `atest keystore2_client_tests`. There are multiple test modules defined across the keystore2 directories (check `Android.bp` files for other targets).

### Aconfig Flags

When declaring new aconfig flags in `keystore2` (under `aconfig/`), you MUST:

1.  Include `is_fixed_read_only: true` in the new flag declaration.
2.  Include `FIXED_READ_ONLY_FLAG_REASON=NATIVE_FLAG_PRE_METADATA_MOUNT` in the commit message to avoid presubmit warnings.


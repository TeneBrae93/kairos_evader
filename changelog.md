# Changelog

All notable changes to Kairos Evader are documented in this file.

## Unreleased

### Added

- `--donut-decoy [PATH]` to enable Donut module overloading (`-j` / `decoy=`), defaulting to `C:\Windows\System32\ieframe.dll`, to avoid crashes with recent MSVC/UCRT payloads that have a `.fptable` section (Donut issue #173).
- Warning when converting a PE with a `.fptable` section and no decoy was supplied.
- `--debug` to build a loader with runtime diagnostics, including error checks and logging to `%TEMP%\kairos_debug.log`.
- `--keep-temp DIR` to retain generated build artifacts such as `loader.c`, `payload.enc`, and `payload_raw.bin`.
- Warning when building a raw shellcode EXE without a console (`--console`).

### Fixed

- Fixed Donut CLI conversion by passing the input with `-i <payload>` instead of as a positional argument.
- Ignored user-supplied `-i`/`--input`/`--file` options in `--donut-args` to avoid duplicate inputs.
- Prevented duplicate `-j` when both `--donut-decoy` and an explicit decoy in `--donut-args` are used.
- Improved invalid `--donut-args` error handling.

### Changed

- Documented direct PE conversion and prebuilt Donut `.bin` usage in `readme.md`, including both the `donut` CLI and `donut-shellcode` Python module backends.

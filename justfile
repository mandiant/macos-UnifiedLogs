default:
    just --list

alias c:= check
check:
    cargo c --lib --bins --tests --examples --benches
    cargo c --manifest-path examples/Cargo.toml --workspace
    cargo c --manifest-path bindings/python/Cargo.toml --all-targets

alias t:= test
test: && test-python
    cargo t --release --lib --bins --tests --examples

alias tp:= test-python
# Rust and Python tests of the Python bindings, in a uv-managed Python (it ships libpython).
[working-directory: 'bindings/python']
test-python:
    uv venv -q --allow-existing --managed-python --python 3.14 .venv
    uv pip install -q --python .venv/bin/python maturin pytest
    PYO3_PYTHON="$PWD/.venv/bin/python" cargo t --release
    VIRTUAL_ENV="$PWD/.venv" .venv/bin/maturin develop -q --release
    MACOS_UNIFIEDLOGS_TEST_ARCHIVE=../../tests/test_data/system_logs_big_sur.logarchive \
        .venv/bin/python -m pytest -q tests

alias b:= bench
bench:
    cargo bench

[macos]
unifiedlog_iterator_live:
    cd examples && cargo run --release -p unifiedlog_iterator -- --mode live

unifiedlog_iterator_logarchive path="../tests/test_data/system_logs_big_sur_public_private_data_mix.logarchive":
    cd examples && cargo run --release -p unifiedlog_iterator -- --mode log-archive --input "{{path}}"


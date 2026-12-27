# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.14 or newer
- make and jq
- `make setup` installs the rest
- Docker, only for `make lab` and `make bench`

`make guards` takes every safety check out of the program, one at a time, and fails when no test notices. It runs every week on a worker of GitHub, and belongs there. A new guard gets a line in `tests/guards.py`.

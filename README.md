<img src=".github/logo.svg" width="72" height="72" alt="">

# strayrecord

Finds DNS records that point to services you no longer have.

Not released yet.

## Install and update

```sh
uv tool install git+https://github.com/umpty/strayrecord@release
uv tool upgrade strayrecord
```

As a library: `uv add git+https://github.com/umpty/strayrecord --branch release`, and `uv lock --upgrade-package strayrecord` to update.

## Usage

```sh
strayrecord world
```

```python
from strayrecord import greet

greet("world")
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)

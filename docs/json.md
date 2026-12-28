# JSON

`strayrecord check --json` writes one document. Fields are added, and are not renamed or removed within a major version.

| Field | Holds |
|---|---|
| `format` | The number of this format, 1 |
| `tool`, `version` | `strayrecord` and its version |
| `started`, `finished` | Moments in UTC, such as `2026-12-28T10:00:00Z` |
| `ranges` | The day of the oldest list of a provider that was used, or `null` |
| `notes` | Texts about the run as a whole, such as an entry of `--accept` that did nothing |
| `zones` | For each zone its `name`, its `source`, the number of `records`, and in `made_by_signing` how many records of DNSSEC were left out |
| `summary` | The number of `records`, of each verdict (`stray`, `in_use`, `not_certain`), of `open_strays` that nobody accepted, and of `unsettled` records |
| `findings` | One object for every record, the most serious first |

## A finding

| Field | Holds |
|---|---|
| `id` | The same on every run, until something in the record changes |
| `zone`, `name`, `type`, `to` | The record. `name` is relative to the zone, and `@` is the zone itself. `type` is `ALIAS` for an alias of Route 53. `to` names a text and does not show it |
| `verdict` | `stray`, `in use` or `not certain` |
| `settled` | `false` when it was not checked or needs a look. Then the exit code is not 0 |
| `seems_gone` | `true` when it looks as if there is nothing left, also where a doubt keeps it from being stray |
| `why` | The proof or the reason, for people |
| `part` | The only part of a text that is stray, such as `include:mail.lapsed.org`, or `null` |
| `claim` | What is known about others who take such a name, or `null`. It is never tried |
| `accepted` | The reason from `--accept`, or `null` |
| `asked` | The questions behind the verdict, each with `time`, `server`, `question` and `answer`. The list is empty when nothing was asked |

An entry of `--accept` counts when `zone`, `name`, `type`, `to`, `verdict`, `settled`, `seems_gone`, `part` and `claim` are the same as here. In the entry `settled` is `true` when it is left out, `seems_gone` is `true` for a stray record and otherwise `false`, and `part` and `claim` are left out when they are `null` here.

A program that stops on what is stray looks at `summary.open_strays`, or at the exit code.

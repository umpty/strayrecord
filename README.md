<img src=".github/logo.svg" width="72" height="72" alt="">

# strayrecord

Finds DNS records that point to services you no longer have, for the owner of a zone.

Not released yet.

## Install and update

```sh
uv tool install git+https://github.com/umpty/strayrecord@release
uv tool upgrade strayrecord
```

It needs [uv](https://docs.astral.sh/uv/), and a network that lets DNS questions through on port 53.

## Usage

Give it a zone file, or the export of your provider, and a list of what is yours:

```sh
strayrecord ranges
strayrecord check winkel.nl.zone --mine-file servers.txt --mine-is-complete
```

```
Stray
  lame  NS  ns1.awsdns-01.com
      ns1.awsdns-01.com does not know the zone lame.winkel.nl, it says: REFUSED. No name server of the zone does
  shop  CNAME  gone.azurewebsites.net
      gone.azurewebsites.net does not exist, 2 name servers say so
      others may be able to take this name at Microsoft Azure, by a list of 2026-12-25
  vpn  A  52.17.8.4
      not in your complete list, AWS eu-west-1 rents it out
  @  TXT  SPF (id fd2f36070521)
      only include:mail.lapsed.org: lapsed.org does not exist, 2 name servers say so. It was never registered, or it expired or is on hold

Not certain, needs a look
  docs  CNAME  winkel.github.io
      GitHub Pages answers for every name. With --http it is asked

Not certain, cannot be seen from outside
  now  CNAME  now.azurewebsites.net
      now.azurewebsites.net exists. Whether it is still yours cannot be seen from outside

13 records in winkel.nl: 4 stray, 7 in use, 2 not certain. 1 needs a look
Keep this to yourself: it shows which of your names others may be able to take.
```

Every record gets one of three verdicts. `--all` also shows what is in use.

| Verdict | Means |
|---|---|
| Stray | There is proof, and the line below the record says which |
| In use | It leads to something in your list, or the name server answers for its zone |
| Not certain | Everything else, with the reason. Some of it needs a look, and some of it nobody can see from outside |

It only reads. It asks DNS questions and changes, registers and claims nothing.

### The list

`servers.txt` has addresses, networks and names, apart from each other by spaces or lines:

```
52.29.0.0/16                 # servers
shop-now.azurewebsites.net
*.int.winkel.nl              # only exist in the office
```

An address that is not in the list is only called stray with `--mine-is-complete`. With that you say that the list has every address that is yours or that a supplier gave you. `strayrecord ranges` gets the lists that providers publish, from AWS, Google Cloud, Oracle Cloud, DigitalOcean, Linode, Vultr, Cloudflare, Fastly and GitHub Pages. They tell a rented address from one of a CDN, which has many customers. Azure is not among them.

### More

```sh
strayrecord check winkel.nl.zone --http
strayrecord check --from cloudflare winkel.nl
strayrecord check --from route53 winkel.nl
strayrecord check winkel.nl.zone --json --output report.json
strayrecord check winkel.nl.zone --accept accepted.toml
```

- `--http` asks services such as GitHub Pages, Heroku and Amazon S3 for the page of a name, because their names always exist. That is one GET for each name, at most two a second, and a redirect is not followed.
- `--from cloudflare` needs a token with the right Zone, DNS, Read in `CLOUDFLARE_API_TOKEN`. `--from route53` needs `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of a user with `route53:ListHostedZonesByName` and `route53:ListResourceRecordSets`. `eval "$(aws configure export-credentials --format env)"` sets them.
- `--output` makes a file that only you can read. The report shows which names others may be able to take, so keep it to yourself.
- [docs/json.md](docs/json.md) describes the JSON document.

Accept what you have looked at. Such a finding is still shown, and no longer counts. It comes back when the record or the verdict changes, and after the day in `until`:

```toml
[[accept]]
zone = "winkel.nl"
name = "docs"
type = "CNAME"
to = "winkel.github.io"
verdict = "not certain"
reason = "Moves in spring"
until = 2027-06-30
```

| Exit code | |
|---|---|
| 0 | Nothing is stray, and nothing needs a look |
| 1 | Something is stray |
| 2 | Wrong usage |
| 3 | Nothing is known to be stray, and something was not checked or needs a look |

### What counts as proof

- A name does not exist when the name servers of its own zone say so, found from the root of the DNS: at least two of them, for two types of records, and again ten seconds later. When there is only one, it has to be that one. A resolver in between is never believed.
- A name server is stray when it answers and does not have the zone, on every address and both times. When it fails, is silent or is your own, that is no proof.
- A service has no such name when its own page says so.
- An address is not yours when it is not in a list that you called complete.

A timeout, a failure and servers that contradict each other are never proof. Your own resolver is also asked, and a name that only exists inside your network is then not certain. When you run it outside that network, put those names in the list.

### What it does not see

- Whether a name that exists is still yours. Somebody else may have it now.
- Records of a name server that are not in the zone, such as those at the registrar.
- What verification texts are still for. They are listed with their service, and their value is never shown.
- Files that a zone file includes. It stops there, and names the program that writes all of it in one file.

What is known about services comes from [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) (CC BY 4.0), and the report shows the date of it.

## Development

```sh
make check
```

`make lab` checks the installed program against real name servers in a container without a network, and `make bench` measures the budgets there. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)

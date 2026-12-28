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
  lame  NS  ns-8.awsdns-01.com
      ns-8.awsdns-01.com does not know the zone lame.winkel.nl, it says: REFUSED. No name server of the zone does
  shop  CNAME  gone.azurewebsites.net
      gone.azurewebsites.net does not exist, both name servers say so
      others may be able to take this name at Microsoft Azure, by a list of 2026-12-25
  vpn  A  52.17.8.4
      not in your complete list, AWS eu-west-1 rents it out
  @  TXT  SPF (id fd2f36070521)
      only include:mail.lapsed.org: lapsed.org does not exist, both name servers say so. It was never registered, or it expired or is on hold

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

A listed name of a domain that does not exist any more still needs a look: anybody may be able to register it.

An address that is not in the list is only called stray with `--mine-is-complete`. With that you say that the list has every address that is yours or that a supplier gave you. `strayrecord ranges` gets the lists that providers publish, from AWS, Google Cloud, Oracle Cloud, DigitalOcean, Linode, Vultr, Cloudflare, Fastly and GitHub Pages. They tell a rented address from one of a CDN, which has many customers. Azure is not among them.

### More

```sh
strayrecord check winkel.nl.zone --http
strayrecord check --from cloudflare winkel.nl
strayrecord check --from route53 winkel.nl
strayrecord check winkel.nl.zone --json --output report.json
strayrecord check winkel.nl.zone --accept accepted.toml
```

- `--http` asks services such as GitHub Pages, Heroku and Amazon S3 for the page of a name, because their names always exist. That is one GET for each name, and a second one for a name that seems stray. It asks at most two a second, and follows no redirect.
- `--from cloudflare` needs a token with the right Zone, DNS, Read in `CLOUDFLARE_API_TOKEN`. `--from route53` needs `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of a user with `route53:ListHostedZonesByName` and `route53:ListResourceRecordSets`. `eval "$(aws configure export-credentials --format env)"` sets them.
- `--output` makes a file that only you can read. The report shows which names others may be able to take, so keep it to yourself.
- [docs/json.md](docs/json.md) describes the JSON document.

Accept what you have looked at. Such a finding is still shown, and no longer counts. It comes back when the record, the verdict or one of the fields below changes, and after the day in `until`. Other words for the same reason do not bring it back:

```toml
[[accept]]
zone = "winkel.nl"
name = "docs"
type = "CNAME"
to = "winkel.github.io"
verdict = "not certain"
settled = false
reason = "Moves in spring"
until = 2027-06-30
```

`settled = false` belongs to what needs a look. A finding with `seems_gone`, a `part` or a `claim` in the JSON document needs the same here.

| Exit code | |
|---|---|
| 0 | Nothing is stray, and nothing needs a look |
| 1 | Something is stray |
| 2 | Wrong usage |
| 3 | Nothing is known to be stray, and something was not checked or needs a look |

### What counts as proof

A record is only stray when nothing is left to doubt, and again ten seconds later:

- **A name does not exist.** Every name server of its zone, found from the root of the DNS, says so on every address, for addresses and for texts. Where this machine has no IPv6, the IPv4 addresses speak for a server. A resolver in between is never believed.
- **A name server does not have the zone.** It refuses on every address, and it is a server of AWS, Azure, Google Cloud, Cloudflare or DigitalOcean by its name, because those only have whole zones. Any other server that refuses needs a look: some balancers refuse the zone and still answer for a name in it. A provider that is still setting up a new zone can refuse it too, so wait until that is done.
- **A service does not have the name.** It shows its own page for unknown names.
- **An address is not yours.** It is not in a list that you called complete, and the lists of all providers are there.

These always leave a doubt, and then the record needs a look or is not certain:

- One server of the zone is silent, fails, cannot be found, or says something else.
- A name on the way is in your list, from the name of the record itself to the end, or your list has names below a delegation. So `*.winkel.nl` in the list leaves a doubt about every record of that zone.
- One of your own resolvers sees something else at any of those names than the internet does, gives no answer, or makes up names. That it fails on a delegation without a working server is normal, and the reason says it.
- The name looks like one from inside a network, or like a proof of ownership. Those often lead to a name that never existed.
- The service is known for names that disappear while something is switched off.

Names that end in `.local`, `.internal`, `.corp` and the like are not sent to the internet. When you run it outside your network, put the names that only exist there in the list.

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

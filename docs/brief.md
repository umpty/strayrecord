# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md), [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | python |
| Owner | ssl |

## Problem

A zone grows. A shop moves, a server is given back, a supplier is gone, and the record stays. Such a record can lead visitors, mail or a whole part of the zone to whoever takes the name or the address next. The owner of the zone wants to clean up and does not dare: nobody knows which records still do something, and deleting the wrong one breaks something.

## Users

People who look after the DNS of a company or of their customers. They have the zone file or the account, and know which servers and services they pay for.

## Prior art

Run on 2026-12-28 in a container without a network, against the same small internet of NSD and Unbound: a zone with 24 records, of which 11 are stray, and with a silent server, a failing server and a name that only exists inside.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| [dnsReaper](https://github.com/punk-security/dnsReaper) at cloned main | Used | 61 signatures. Reads zone files and accounts of many providers. Found the dead CNAMEs and the lame delegation | Called `www CNAME @` a takeover, because it reads `@` as a name. Called the silent and the failing name server "CONFIRMED". Said nothing about the delegation to a domain that is gone, the dead MX, the dead include in SPF, the DMARC address and the returned address. Exit code 0 | Reading zones from an account |
| [Subdomain Sleuth](https://github.com/yahoo/SubdomainSleuth) at cloned main | Used | Made for owners, reads a zone file, found the delegation to a gone domain | Called both working name servers of the zone dangling, and the silent server, the failing server and the internal name too. No MX, SPF or addresses. Last change in 2024 | Asking name servers themselves |
| [BadDNS](https://github.com/blacklanternsecurity/baddns) 2.5.0 | Used for CNAME, NS and MX, read for the rest | Many modules, among them SPF and DMARC | One name at a time, and it does not read a zone. Called the internal name a possible takeover, and said nothing about the lame delegation and the dead MX. SPF and DMARC need a file from GitHub before they start | Looking inside SPF |
| [dangling-records-finder](https://github.com/pogao/dangling-records-finder) | Read | Reads a zone file | CNAME to seven services only | |
| [Ghostbuster](https://github.com/assetnote/ghostbuster) | Read | Compares addresses in Route 53 with those you have at AWS | AWS only | The comparison with a list |
| [findmytakeover](https://github.com/anirudhbiyani/findmytakeover) 3.2.0 | Read its README | Compares zones with what the accounts at AWS, Azure, Google Cloud, Oracle Cloud and Cloudflare really have, so nobody has to write a list. Also MX, SRV and includes in SPF, services over HTTP, and a baseline | Needs keys that can read all of those accounts, and says that a resource it does not recognize can be reported falsely. It only finds a delegation to name servers of a provider that it inventories. No plain zone files are named, and nothing is said about records that are fine | |
| [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | Read | The best list of services | A list | What services say about unknown names |

## What makes this one worth using

1. It says something about every record, also "in use" and "not certain", with the reason. The ones that were run only list what they think is wrong, and are silent about what they did not look at.
2. It asks for proof. In the test above the others called working, silent and internal names dangling. That is what makes people delete the wrong record.
3. It works from a zone file and a list, and looks where signatures do not reach: rented addresses, mail servers, senders in SPF inside other lists, and addresses for reports.

Who has everything at the large clouds and can hand out keys to read all of it is better off with findmytakeover: an account knows better than a list what still exists. This one needs no key and no cloud, and also works for servers that are rented elsewhere.

Who searches for names of others to take over is better off with dnsReaper or BadDNS, which know more services.

## Stack

Python: many small checks, and dnspython reads zone files and messages of every type ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3). The time goes to waiting for name servers.

## Scope

- `strayrecord check` for zone files, for Cloudflare and for Route 53, as text and JSON.
- A, AAAA, CNAME, DNAME, NS, MX, SRV, PTR, HTTPS, SVCB, and SPF, DMARC and TLS reports in TXT. Other types are named as not judged.
- A list of what is yours, and the lists of addresses that providers publish.
- `--http` for services whose names always exist.
- Accepted findings with a reason and a day.

## Non goals

- Taking, registering or changing anything, or trying whether that is possible.
- Guessing names that are not in the zone.
- Watching a zone. Run it from a timer and look at the exit code.
- Looking at the hosts behind the records.

## Updates

`uv tool upgrade`. The lists of providers are in the cache, have a version, and are made again by `strayrecord ranges`.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| Start, 95th percentile of 100 runs of `--version` | under 200 ms | `make bench` |
| 1000 names at one service with two name servers, of which 100 are gone | under 90 s | `make bench` |
| Resident memory of that | under 150 MB | `make bench` |

Measured on a worker of GitHub on 2026-12-28: 59 ms, 75 s and 39 MB. The second one is a matter of manners: one server gets at most 20 questions a second.

## Entry points

| Input | Defended against |
|---|---|
| Zone files | At most 256 MB and 250,000 records. No other file is opened. What cannot be read stops the run, with the line |
| Answers of name servers | Only from the server that was asked, only about its own zone, and only as its own word. Limits on the steps, the aliases, the servers and the depth |
| Addresses in answers and records | Nothing outside the internet is contacted, so a zone cannot point this at the network it runs in. The own resolver is the exception |
| Pages of services | One request in each round to the address that was looked up, 256 KB, ten seconds. A service that is silent three times is not asked again. No redirect |
| Lists of providers and accounts | Over TLS, at most 64 MB. A redirect is never followed with a key |
| Keys | From the environment, and in no message. Only GET is used, so a key that can read is enough |
| Names and texts in the output | Control and invisible characters are written out. A text is named and never shown, because it can hold a token or an address of a person |
| The report | Shows an attacker the way. `--output` makes it readable by its owner only |

Out of scope: somebody on the path who forges the answers of all name servers of a zone. DNSSEC is not checked. A network that answers in place of everybody is recognized by asking an address where nobody is.

## Choices

- **The way starts at the root.** A resolver can lie, filter and remember old answers. So names are looked up from the root, and the own resolver is only asked for a reason to doubt.
- **One place says "stray".** `judge/proof.py` takes a proof of which no part can be left out: every name on the way from the record itself, what every address of every server said, and the doubts of the check. It asks every own resolver about every name by itself. A proof that skips a server or an address is an error and no verdict.
- **Every address of every server has to agree.** One silent address of a zone is enough for "needs a look". That leaves more to look at, and never calls a record stray on half an answer.
- **A refused zone is not always a lost zone.** Balancers answer for single names, so names below a delegation can only prove that it is in use. Only hosts of whole zones are believed when they refuse. Azure, Cloudflare and DigitalOcean document the names of their servers, and [Google](https://docs.cloud.google.com/dns/docs/migrating) its shards A to E. AWS documents the four servers for [private zones](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-private.html), which are left out here. The way it counts the others is seen in names in use and not documented: 512 for each end and eight in a domain. A server that does not fit needs a look.
- **An own resolver is compared, not only asked.** Everybody can see most names, so knowing one says nothing. Seeing something else there does.
- **"In use" needs the list.** A name that exists can belong to somebody else by now, so existing is not enough.
- **An address needs a list that is called complete.** One forgotten server would otherwise be called stray. This is a word more to type than in the first plan.
- **A domain is not called "not registered".** A domain on hold does not exist in the DNS either.
- **Names that come and go are no proof**: an Azure virtual machine or Traffic Manager profile that is off, a stopped database, a tunnel, and the names for renewing certificates.
- **No fixed copy of the lists of providers.** They change every week, and most have no license.

## Deviations

- No CWE and no CVSS: a finding is a record to clean up, and how serious it is depends on what was behind it. Strays that others can take come first.
- No SARIF, and no shell completions or manual page.
- A run is not resumed. It takes minutes at most, and a second look needs the same moment.

## Done

- `make lab` finds every stray record in the zone above and calls nothing else stray, with the program as it is installed.
- The lab sees no packet but DNS and web requests, and no request but `GET /`.
- No test with a silent, failing, lying or contradicting server ends in "stray".
- No value of a text, key or mailbox appears in any output.
- The budgets are met.

"""Judges a name by what the service that it points to says about it."""

from http import HTTPStatus

from strayrecord.judge.proof import NoSuchPage, Proof, judged
from strayrecord.judge.way import Way
from strayrecord.judge.world import World
from strayrecord.model import Judgement, bare, cannot_tell, look_again
from strayrecord.services import Service


def judge_page(world: World, way: Way, service: Service, addresses: tuple[str, ...]) -> Judgement:
    """Only the page that the service has for unknown names is proof, not some words of it."""
    owner = way.record.owner
    if world.pages is None:
        return look_again(f"{service.name} answers for every name. With --http it is asked")
    if owner.labels[0] == b"*":
        return look_again(f"{service.name} answers for every name, and * has no page to ask for")
    page = world.pages.get(owner, service.name, addresses)
    asked = (page.asked,)
    if service.page and service.page.search(page.text) and page.status >= HTTPStatus.BAD_REQUEST:
        why = f'{service.name} says about {bare(owner)}: "{service.says}"'
        return judged(
            world,
            Proof(
                why=why,
                way=way,
                evidence=NoSuchPage(service.name),
                asked=asked,
                claim=service.claim,
                doubts=(),
            ),
        )
    if HTTPStatus.OK <= page.status < HTTPStatus.BAD_REQUEST:
        moved = page.status >= HTTPStatus.MULTIPLE_CHOICES
        seen = "sends visitors on to another address" if moved else "has a page for it"
        return cannot_tell(f"{service.name} {seen}. Whether it is yours is not known", asked)
    return look_again(
        f"{service.name} does not say whether it knows the name: {page.asked.answer}", asked
    )

"""Judges a name by what the service that it points to says about it."""

from http import HTTPStatus

from dns.name import Name

from strayrecord.judge.proof import Proof, judged
from strayrecord.judge.world import World
from strayrecord.model import Judgement, bare, cannot_tell, look_again
from strayrecord.services import Service


def judge_page(
    world: World, owner: Name, service: Service, addresses: tuple[str, ...]
) -> Judgement:
    """Only the page that the service has for unknown names is proof, not some words of it."""
    if world.pages is None:
        return look_again(f"{service.name} answers for every name. With --http it is asked")
    if owner.labels[0] == b"*":
        return look_again(f"{service.name} answers for every name, and * has no page to ask for")
    page = world.pages.get(owner, service.name, addresses)
    asked = (page.asked,)
    if service.page and service.page.search(page.text) and page.status >= HTTPStatus.BAD_REQUEST:
        why = f'{service.name} says about {bare(owner)}: "{service.says}"'
        return judged(world, Proof(why, asked, claim=service.claim))
    if HTTPStatus.OK <= page.status < HTTPStatus.BAD_REQUEST:
        moved = page.status >= HTTPStatus.MULTIPLE_CHOICES
        seen = "sends visitors on to another address" if moved else "has a page for it"
        return cannot_tell(f"{service.name} {seen}. Whether it is yours is not known", asked)
    return look_again(
        f"{service.name} does not say whether it knows the name: {page.asked.answer}", asked
    )

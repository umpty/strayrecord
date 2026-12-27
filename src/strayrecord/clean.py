"""Makes text from outside safe to show."""

import unicodedata

HIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
LONGEST = 300
LONGEST_REASON = 4000


def clean(text: str, longest: int = LONGEST) -> str:
    """One line of limited length, with nothing that steers a terminal or hides itself."""
    cut = f"{text[:longest]}... ({len(text)} characters)" if len(text) > longest else text
    return "".join(
        f"\\u{{{ord(sign):x}}}"
        if unicodedata.category(sign) in HIDDEN or (sign.isspace() and sign != " ")
        else sign
        for sign in cut
    )

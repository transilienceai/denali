"""Email providers that a request for access cannot come from.

Copied from the Transilience website, so that Denali, BrandMonitoring and the website ask for the
same thing: `app/lib/company-from-email.ts` and `app/lib/work-email-validation.ts` in
`transilienceai/transilience-ai` at c8e42a5a. When a list changes there, change it here too.
"""

from __future__ import annotations

# Free and personal mailboxes.
_PERSONAL = """
gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.co.in yahoo.es yahoo.it yahoo.ca
yahoo.fr yahoo.de ymail.com rocketmail.com hotmail.com hotmail.co.uk hotmail.fr outlook.com
outlook.in outlook.co.uk live.com live.co.uk msn.com aol.com icloud.com me.com mac.com
proton.me protonmail.com pm.me gmx.com gmx.de gmx.net gmx.us web.de mail.com email.com
inbox.com mail.ru yandex.com yandex.ru zoho.com zohomail.com hey.com fastmail.com
fastmail.fm tutanota.com tutanota.de tuta.io duck.com hushmail.com qq.com 163.com 126.com
sina.com sina.cn naver.com daum.net rediffmail.com comcast.net verizon.net att.net
sbcglobal.net cox.net charter.net earthlink.net bellsouth.net shaw.ca rogers.com
btinternet.com sky.com orange.fr free.fr wanadoo.fr t-online.de libero.it virgilio.it
bigpond.com optusnet.com.au
"""
# Temporary inboxes.
_TEMPORARY = """
mailinator.com 10minutemail.com 10minutemail.net guerrillamail.com guerrillamail.info
guerrillamail.biz guerrillamail.org sharklasers.com tempmail.com tempmail.net temp-mail.org
yopmail.com throwaway.email throwawaymail.com fakeinbox.com dispostable.com getnada.com
nada.email trashmail.com trashmail.de maildrop.cc mintemail.com mytemp.email emailondeck.com
spam4.me moakt.com
"""
# What people type when they don't want to give a real address.
_PLACEHOLDER = """
example.com example.org example.net example test.com test.org test.net test foo.com bar.com
baz.com asdf.com qwerty.com domain.com email.test localhost local invalid
"""

_REFUSED = frozenset(f"{_PERSONAL} {_TEMPORARY} {_PLACEHOLDER}".split())


def is_refused_email_host(host: str) -> bool:
    """True for a listed provider and for every subdomain of one."""
    labels = host.split(".")
    return any(".".join(labels[index:]) in _REFUSED for index in range(len(labels)))

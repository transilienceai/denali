# The sign-in page's look

Status: asked for on 30 December 2026 ("i want a similar kind of design for denali also"), after
BrandMonitor's new sign-in page. It replaces the example agent on the left of
[the invite-only page](2026-12-30-invite-only-sign-in-design.md). Every step, address and refusal
described there stays as it is.

![On a computer](assets/2026-12-30-sign-in-look/computer.webp)
![On a phone](assets/2026-12-30-sign-in-look/phone.webp)

## What someone sees

- **On a computer:** a purple panel with "Know what your AI agents can do.", one large object at a
  time with its name and one sentence, and a row of twelve icons that behaves like the Dock on a Mac.
  Beside it a roomier form.
- **On a phone, an upright tablet or in a very low window:** a purple band that takes the height the
  form leaves, and the form on a sheet below it. Google and Microsoft stand side by side.
- A new object comes every 4 seconds, on a phone every 3. Pointing at an icon or choosing it shows
  its object. Nothing moves by itself while someone uses the form or the row, or asks for less motion.

## Approaches

| | Trade-off |
| --- | --- |
| **A. BrandMonitor's layout and movement, with Denali's own twelve objects (chosen)** | Both products look like one family. The two pages are separate code, because one is Next.js with CSS modules and the other a Vite app with plain style sheets. |
| B. Share one component between the products | Needs a package that both repositories build and release, for one page each. |
| C. Only the colours and the wider form | Small, and it misses what the page is liked for. |

## The twelve

Lilac is the customer's own, orange is what needs their attention, ink is the place it happens in.
Each sentence is something Denali does today:

| Shown | Object | Where it comes from |
| --- | --- | --- |
| AI agents | Robot | AWS AgentCore and Bedrock inventory, repository scans |
| Shadow AI | Ghost with an app | `DENALI-ISSUE-SHADOW-AI-CONSENT-USE-001` |
| Unapproved tools | Toolbox | `DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001` |
| AI models | Chip | `DENALI-RUNTIME-UNREVIEWED-MODEL-001` |
| MCP servers | Plug and socket | Repository scans, AgentCore gateways |
| Broad permissions | Badge | `DENALI-AWS-AI-IAM-001` |
| Missing guardrails | Broken barrier | `DENALI-REPO-AI-GRD-001`, `-002` |
| Code to cloud | Cloud with code marks | Code-to-cloud links |
| Vulnerabilities | Bug on a package | Syft and Grype imports |
| Agent skills | Book | Skill files found in repositories |
| Missing logs | Camera with a taped lens | `DENALI-AWS-AI-LOG-001` |
| Agent activity | Steps under a magnifier | Agent sessions |

Data stores are left out: only the demo data has them. The pictures show no company's name or logo.

## Where it is

- `WhatDenaliFinds.tsx`: the list, whose turn it is, and what the pointer does in the row.
- `whatDenaliFinds.css`: everything else about it, including how long an object stays.
- `signedOut.css`: the two layouts and the form.
- `signInPictures/`: twelve pictures and `dock.avif`, which has all of them as icons, in the same order.

The style sheet counts on twelve. To add or swap one, change the list, `--end`, `11` and `1200%` in
the style sheet, and the pictures. A word below an icon has room for nine letters.

## Making the pictures

Python 3.13 with `bpy`, `numpy` and `Pillow` 12 or later. On a Mac it renders on the graphics card;
`CPU=7` renders on seven processor threads instead.

```sh
cd docs/superpowers/specs/assets/2026-12-30-sign-in-look/objects
NAMES=(agents shadow tools models plugs badge barrier cloud bug skills camera steps)
WALL=1.15 python -I studio.py out 1600 64 "${NAMES[@]}"
python -I crop.py out pictures 1200 0.7 2.6 "${NAMES[@]}"   # the order is the order of the icons
cp pictures/*.avif ../../../../../../web/src/signInPictures/
```

`studio.py` has the camera, the light and the palette of BrandMonitor's page.

## What must stay true

- In a window of 1280 by 590 or more, and on a phone of 360 by 640 or more, all of it fits without
  scrolling. There is never anything to scroll sideways.
- No words touch, none are cut off, and none on the purple are smaller than 10 px.
- All pictures together stay under 450 KB. The first one and the form come before the other eleven.
- Everything can be reached with the keyboard, and the focus can be seen.
- High contrast shows every text and icon. With less motion nothing moves or changes by itself.
- The first turn begins only once the script listens. Otherwise Safari never reports the end of a
  round, and the first object would stay.

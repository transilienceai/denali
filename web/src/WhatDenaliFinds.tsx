import { useEffect, useState, type CSSProperties, type PointerEvent } from "react";
import { flushSync } from "react-dom";
import DenaliBrand from "./DenaliBrand";
import agents from "./signInPictures/agents.avif";
import badge from "./signInPictures/badge.avif";
import barrier from "./signInPictures/barrier.avif";
import bug from "./signInPictures/bug.avif";
import camera from "./signInPictures/camera.avif";
import cloud from "./signInPictures/cloud.avif";
import models from "./signInPictures/models.avif";
import plugs from "./signInPictures/plugs.avif";
import shadow from "./signInPictures/shadow.avif";
import skills from "./signInPictures/skills.avif";
import steps from "./signInPictures/steps.avif";
import tools from "./signInPictures/tools.avif";

type Find = {
  name: string;
  /** Stands below the icon, each word on a line of its own. There is room for nine letters. */
  short: string;
  sentence: string;
  picture: string;
};

/**
 * What Denali finds, in the order in which the pictures take turns. Every sentence is
 * something Denali really does: check it against the source named above it before changing it.
 *
 * The pictures are our own renders. The scripts that make them, and `dock.avif` with all
 * twelve as icons in this order, are in
 * `docs/superpowers/specs/assets/2026-12-30-sign-in-look`. Never put a real company's name in one.
 */
const FINDS: readonly Find[] = [
  // connectors/aws_agentcore.py, aws_bedrock.py, repository.py
  { name: "AI agents", short: "AI agents", sentence: "The ones running in your cloud, and the ones in your code.", picture: agents },
  // DENALI-ISSUE-SHADOW-AI-CONSENT-USE-001
  { name: "Shadow AI", short: "Shadow AI", sentence: "AI apps your people sign in to that nobody has reviewed.", picture: shadow },
  // DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001
  { name: "Unapproved tools", short: "Agent tools", sentence: "Tools an agent used although nobody approved them.", picture: tools },
  // DENALI-RUNTIME-UNREVIEWED-MODEL-001
  { name: "AI models", short: "AI models", sentence: "The models your AI calls, and which ones nobody has reviewed.", picture: models },
  // connectors/repository.py, aws_agentcore.py, mcp_http.py
  { name: "MCP servers", short: "MCP servers", sentence: "The connections that give your agents their tools.", picture: plugs },
  // DENALI-AWS-AI-IAM-001
  { name: "Broad permissions", short: "Broad access", sentence: "Cloud roles that allow more AI models than an app needs.", picture: badge },
  // DENALI-REPO-AI-GRD-001 and -002
  { name: "Missing guardrails", short: "No guardrail", sentence: "AI calls in your code that run without an AWS guardrail.", picture: barrier },
  // connectors/code_to_cloud.py
  { name: "Code to cloud", short: "Code\u00a0to cloud", sentence: "Which code is behind the AI that runs in your cloud.", picture: cloud },
  // connectors/grype_json.py, syft_json.py
  { name: "Vulnerabilities", short: "Known flaws", sentence: "Known flaws in the software your AI apps are made of.", picture: bug },
  // AssetKind.AI_SKILL in connectors/repository.py
  { name: "Agent skills", short: "Agent skills", sentence: "Skill files in your code that tell agents what to do.", picture: skills },
  // DENALI-AWS-AI-LOG-001
  { name: "Missing logs", short: "Missing logs", sentence: "AI calls on AWS that leave no record of what was asked.", picture: camera },
  // investigations.py
  { name: "Agent activity", short: "Agent steps", sentence: "What an agent did, step by step, and which tools it used.", picture: steps },
];
/** Of every picture, in pixels. They are square. */
const PICTURE_SIZE = 1200;

/** Numbers for the styles, which do most of the arithmetic. */
const numbers = (values: Record<`--${string}`, number>) => values as CSSProperties;
const between = (lowest: number, value: number, highest: number) => Math.min(Math.max(value, lowest), highest);

/** One of the styles' numbers as it is at this moment. An older browser doesn't know that it is a number. */
function numberNow(row: Element, name: `--${string}`, otherwise: number) {
  const value = Number.parseFloat(getComputedStyle(row).getPropertyValue(name));
  return Number.isNaN(value) ? otherwise : value;
}

/** The most that the wave pushes an icon aside. At both ends of the row the styles leave room for twice that. */
const PUSH = 0.81;

/**
 * How far aside the icon at a point of the screen is, with the wave and with the row. This and all places
 * on the row are counted in icons: 2.5 is where the middle of the third one is without a wave.
 */
function pushedAside(row: Element, x: number) {
  const { left, width } = row.getBoundingClientRect();
  const icons = [...row.querySelectorAll("input")].map((icon) => icon.getBoundingClientRect());
  const index = Math.max(icons.filter((icon) => icon.left <= x).length - 1, 0);
  const icon = icons[index];
  const part = between(0, (x - icon.left) / icon.width, 1);
  return (icon.left + part * icon.width - left) / width * FINDS.length - index - part;
}

/** Browsers draw an empty frame for a picture that can't be loaded. */
function hideIfBroken(picture: HTMLImageElement | null) {
  if (picture?.complete && picture.naturalWidth === 0) picture.style.visibility = "hidden";
}

/**
 * The purple side of the signed-out page, made like the one of BrandMonitor. The styles say how
 * long each picture stays, and when none of them moves on by itself.
 */
export default function WhatDenaliFinds() {
  /** Which one is shown, and a number for its icon's hop: a new one for each hop, and 0 for none. */
  const [{ now, hop }, show] = useState({ now: 0, hop: 0 });
  /**
   * What the pointer is on in the row of icons, or was last, and how far aside that stays:
   * otherwise it would slip away from under the pointer while the wave comes there. And how
   * it was when the pointer came, with the place where the wave was, and with how much
   * further aside it was than there is room for: the row can still be on its way back.
   */
  const [{ pointing, place, aside, came }, setPointer] = useState({ pointing: false, place: 0, aside: 0, came: { at: 0, aside: 0, over: 0, wave: 0 } });
  /**
   * Whether an icon with the focus has a ring: not after a click. `:focus-visible` can't
   * say it, because Safari shows that after a click, and not after an arrow key.
   */
  const [ring, setRing] = useState(true);
  /**
   * Whether the pictures take turns: not before this script listens. To a page that began to
   * listen after the start, Safari never says that a round is over, and the first one would stay.
   */
  const [turning, setTurning] = useState(false);
  useEffect(() => setTurning(true), []);

  const choose = (index: number) => show((last) => ({ now: index, hop: last.hop + 1 }));
  const point = (index: number) => show((last) => (last.now === index ? last : { now: index, hop: 0 }));
  function follow({ clientX, currentTarget }: PointerEvent) {
    const { left, width } = currentTarget.getBoundingClientRect();
    const at = (clientX - left) / width * FINDS.length;
    let start = came;
    if (!pointing) {
      const pushed = pushedAside(currentTarget, clientX);
      const kept = between(-PUSH, pushed, PUSH);
      start = { at, aside: kept, over: pushed - kept, wave: numberNow(currentTarget, "--wave", at) };
    }
    // While the pointer goes on, the row comes back to its place: after four icons it is there.
    const stays = start.aside * Math.max(0, 1 - Math.abs(at - start.at) / 4);
    const on = between(0, at - stays, FINDS.length - 0.001);
    setPointer({ pointing: true, place: on, aside: stays, came: start });
    point(Math.floor(on));
  }
  /** The wave goes back to the current icon. */
  function release(row: Element) {
    // A finger can come and go at once, before the page shows that it came. Then nothing has to stop.
    if (pointing) {
      // First it stops where it is, and the browser has to take note of that. Otherwise Chromium
      // and Safari would let its way back start where it was going to, and the row would jump.
      const wave = numberNow(row, "--wave", place);
      const shift = numberNow(row, "--shift", aside);
      flushSync(() => setPointer(({ came: { at } }) => ({ pointing: true, place: wave, aside: shift, came: { at, aside: shift, over: 0, wave } })));
      numberNow(row, "--wave", wave);
    }
    setPointer((last) => (last.pointing ? { ...last, pointing: false } : last));
  }
  function leave({ currentTarget, pointerType }: PointerEvent) {
    release(currentTarget);
    // A mouse passes other icons on its way out. The one that was clicked has the focus, and comes back.
    const clicked = [...currentTarget.querySelectorAll("input")].findIndex((icon) => icon === document.activeElement);
    if (clicked >= 0 && pointerType !== "touch") point(clicked);
  }

  return <section className={`finds${turning ? " is-turning" : ""}${pointing ? " is-pointing" : ""}`} style={numbers({ "--now": now })} aria-label="What Denali finds">
    <DenaliBrand />
    <p className="finds-headline">Know what <br /><span>your AI agents</span> <br className="finds-cut" />can do.</p>
    {/* Safari stops announcing a list without bullets, unless it says that it is one. */}
    <ul
      className="finds-list" role="list"
      // Each round of the list's own animation is one turn. The pictures in it have rounds as well.
      onAnimationIteration={({ target, currentTarget }) => { if (target === currentTarget) choose((now + 1) % FINDS.length); }}
    >
      {FINDS.map(({ name, sentence, picture }, index) => (
        <li key={name} style={numbers({ "--turn": index })}>
          {/* Eleven of them wait for the form, and for the one that is shown first. */}
          <img
            className="finds-picture" src={picture} width={PICTURE_SIZE} height={PICTURE_SIZE} alt=""
            fetchPriority={index === 0 ? undefined : "low"} decoding="async"
            ref={hideIfBroken} onError={({ currentTarget }) => hideIfBroken(currentTarget)}
          />
          <p className="finds-name">{name}</p>
          <p className="finds-sentence">{sentence}</p>
        </li>
      ))}
    </ul>
    <div
      className={`finds-dock${ring ? " has-ring" : ""}`} role="radiogroup" aria-label="Show what Denali finds"
      style={numbers({ "--pointer": place, "--aside": aside, "--from": came.wave, "--over": came.over })}
      onPointerMove={follow} onPointerLeave={leave}
      onPointerDown={(event) => {
        setRing(false);
        // A mouse that was here before the page hasn't moved yet. A finger may only want to scroll.
        if (event.pointerType !== "touch") follow(event);
      }}
      onKeyUp={({ key, currentTarget }) => {
        if (key !== "Tab" && !key.startsWith("Arrow")) return;
        setRing(true);
        release(currentTarget); // Also from a mouse that rests here.
      }}
    >
      <span className="finds-shelf" />
      {FINDS.map(({ name, short }, index) => (
        <label key={name} className={`finds-icon${index === now ? " is-current" : ""}`} style={numbers({ "--turn": index })}>
          <input
            type="radio" name="finds" checked={index === now} onChange={() => choose(index)}
            // Otherwise the browser's Back brings the old choice back, but not its picture.
            autoComplete="off"
            // A click on the one that is shown is no change, and Safari doesn't focus what is clicked.
            onClick={({ currentTarget }) => { currentTarget.focus({ preventScroll: true }); choose(index); }}
          />
          {/* A new key, so that each hop starts from the beginning. */}
          <span key={index === now ? hop : 0} className={`finds-tile${index === now && hop > 0 ? " is-hopping" : ""}`} />
          <span className="finds-short">{short}</span>
        </label>
      ))}
    </div>
  </section>;
}

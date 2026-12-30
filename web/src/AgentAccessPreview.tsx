import { useState, type CSSProperties } from "react";

type Ability = { does: string; how: string; risky?: boolean };
type ExampleAgent = { name: string; where: string; icon: string; can: Ability[] };

/**
 * Made-up agents. Every risky line is something Denali detects from real
 * sources, so change it only together with the rule named beside it.
 */
const AGENTS: ExampleAgent[] = [
  {
    name: "Support agent", where: "Runs on AWS", icon: "aws",
    can: [
      { does: "Look up customers", how: "Approved" },
      { does: "Update customer records", how: "Approved" },
      { does: "Search help articles", how: "Approved" },
      // DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001
      { does: "Send email", how: "The agent used this tool, and nobody approved it.", risky: true },
    ],
  },
  {
    name: "Sales assistant", where: "In a GitHub repo", icon: "github",
    can: [
      { does: "Post Slack messages", how: "In its code" },
      { does: "Update HubSpot deals", how: "In its code" },
      { does: "Save files to Amazon S3", how: "In its code" },
      // DENALI-REPO-AI-GRD-001 and -002
      { does: "Call Claude on Bedrock", how: "This call in its code sets no AWS guardrail.", risky: true },
    ],
  },
  {
    name: "Meeting notes app", where: "In Microsoft Entra", icon: "entra",
    can: [
      { does: "Sign people in", how: "Access granted" },
      { does: "Read calendars", how: "Access granted" },
      { does: "Read contacts", how: "Access granted" },
      // DENALI-ISSUE-SHADOW-AI-CONSENT-USE-001
      { does: "Read and change mail", how: "People already use this app, and nobody has reviewed it.", risky: true },
    ],
  },
  {
    name: "Invoice reader", where: "Runs on Azure", icon: "azure",
    can: [
      { does: "Read invoices", how: "Approved" },
      { does: "Match purchase orders", how: "Approved" },
      { does: "Look up suppliers", how: "Approved" },
      { does: "Draft payments", how: "Approved" },
    ],
  },
];

// Everything below is in percent of the picture's height.
/** Between two agents, and between two abilities. */
const GAP = 1.5;
/** Between two strands where they leave the agent. */
const STRAND_GAP = 0.5;
/** A risky ability takes more room than the others. */
const RISKY_SIZE = 1.45;
const AGENT_HEIGHT = (100 - GAP * (AGENTS.length - 1)) / AGENTS.length;
const agentTop = (index: number) => index * (AGENT_HEIGHT + GAP);

/** Where each ability's band sits, and the strand that joins it to its agent. */
function layout(index: number) {
  const sizes = AGENTS[index].can.map(({ risky }) => (risky ? RISKY_SIZE : 1));
  const total = sizes.reduce((sum, size) => sum + size, 0);
  const gaps = sizes.length - 1;
  let left = agentTop(index);
  let right = 0;
  return sizes.map((size) => {
    const width = (size / total) * (AGENT_HEIGHT - STRAND_GAP * gaps);
    const height = (size / total) * (100 - GAP * gaps);
    const [from, to] = [left, right];
    left += width + STRAND_GAP;
    right += height + GAP;
    return {
      place: { top: `${to}%`, height: `${height}%` } satisfies CSSProperties,
      strand: `M0 ${from}C50 ${from} 50 ${to} 100 ${to}L100 ${to + height}C50 ${to + height} 50 ${from + width} 0 ${from + width}Z`,
    };
  });
}

/** Pick an agent and see what it can do. */
export default function AgentAccessPreview() {
  const [picked, setPicked] = useState(0);
  const { name, can } = AGENTS[picked];
  const bands = layout(picked);

  return <section className="agent-access" aria-label="Example of what Denali shows">
    <p>Agents and apps found</p>
    <p className="agent-access-caption">What it can do</p>
    <div className="agent-access-picture">
      <div>
        {AGENTS.map((agent, index) => (
          <button
            key={agent.name} type="button" className="agent-access-agent" aria-pressed={index === picked}
            style={{ top: `${agentTop(index)}%`, height: `${AGENT_HEIGHT}%` }} onClick={() => setPicked(index)}
          >
            <span className="agent-access-tile">
              <img src={`/provider-icons/${agent.icon}.svg`} alt="" />
              {agent.can.some(({ risky }) => risky) && <><i /><span className="agent-access-hidden">Flagged.</span></>}
            </span>
            <span className="agent-access-name"><strong>{agent.name}</strong><small>{agent.where}</small></span>
          </button>
        ))}
      </div>
      <div className="agent-access-strands">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="agent-access-reach"><stop offset="0" /><stop offset="1" /></linearGradient>
            <linearGradient id="agent-access-risk"><stop offset="0" /><stop offset="1" /></linearGradient>
          </defs>
          {bands.map(({ strand }, index) => (
            <path key={index} d={strand} fill={`url(#agent-access-${can[index].risky ? "risk" : "reach"})`} />
          ))}
        </svg>
      </div>
      <ul aria-live="polite" aria-label={`What the ${name} can do`}>
        {can.map(({ does, how, risky }, index) => (
          <li key={index} className={risky ? "is-risky" : undefined} style={bands[index].place}><strong>{does}</strong><span>{how}</span></li>
        ))}
      </ul>
    </div>
    <p className="agent-access-example">Example data</p>
  </section>;
}

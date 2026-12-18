import { ArrowUpRight, Waypoints } from "lucide-react";
import type { Coverage } from "./types";

const states: Record<Coverage["state"], string> = {
  complete: "Complete",
  partial: "Partial",
  failed: "Failed",
  not_supported: "Unsupported",
  unknown: "Unknown",
};

export function CollectionCoverage({ coverage, onViewSources, onViewConnections }: {
  coverage: Coverage[];
  onViewSources: () => void;
  onViewConnections: () => void;
}) {
  const total = coverage.length;
  const counts: Record<Coverage["state"], number> = {
    complete: 0, partial: 0, failed: 0, not_supported: 0, unknown: 0,
  };
  for (const { state } of coverage) counts[state]++;
  let used = 0;
  const segments = (Object.keys(states) as Coverage["state"][]).map((state) => {
    const count = counts[state];
    const start = used;
    used += count;
    return { state, count, start };
  });
  // Never round a partial collection up to 100%.
  const percent = total ? (counts.complete === total ? 100 : Math.min(99, Math.round(counts.complete * 100 / total))) : null;
  return (
    <section className="panel collection-coverage" aria-label="Collection coverage">
      <div className="overview-heading">
        <h3>Collection coverage</h3>
        <button onClick={total ? onViewSources : onViewConnections}>
          {total ? "View sources" : "Connections"} <ArrowUpRight size={16} />
        </button>
      </div>
      {total ? (
        <>
          <div className="coverage-breakdown">
            <div className="coverage-ring" aria-hidden="true">
              <svg viewBox="0 0 120 120">
                {segments.map(({ state, count, start }) => {
                  if (!count) return null;
                  const length = count / total * 100;
                  const gap = count === total ? 0 : Math.min(0.8, length / 4);
                  return <circle key={state} data-state={state} cx="60" cy="60" r="53" pathLength="100"
                    strokeDasharray={`${length - gap} ${100 - length + gap}`} strokeDashoffset={-100 * start / total} />;
                })}
              </svg>
              <strong>{percent}%</strong>
              <span>Complete</span>
            </div>
            <dl>
              {segments.map(({ state, count }) => (
                <div key={state} data-state={state}><dt>{states[state]}</dt><dd>{count.toLocaleString()}</dd></div>
              ))}
            </dl>
          </div>
          <p>{counts.complete.toLocaleString()} of {total.toLocaleString()} declared collection {total === 1 ? "plane" : "planes"} complete</p>
        </>
      ) : (
        <div className="overview-empty">
          <Waypoints />
          <strong>No coverage data yet</strong>
          <span>Check your connections and collect evidence to see coverage here.</span>
        </div>
      )}
    </section>
  );
}

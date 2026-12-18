import { LoaderCircle } from "lucide-react";

type LoadingMessage = { label: string; detail?: string };

export function LoadingStatus({ label, detail }: LoadingMessage) {
  return (
    <div className="loading-status" role="status" aria-live="polite" aria-atomic="true">
      <LoaderCircle className="spin" aria-hidden="true" />
      <div>{label}{detail && <p>{detail}</p>}</div>
    </div>
  );
}

function Rows({ count }: { count: number }) {
  return (
    <div className="skeleton-rows">
      {Array.from({ length: count }, (_, index) => (
        <div key={index}><span /><span /><span /></div>
      ))}
    </div>
  );
}

function OverviewSkeleton() {
  return <>
    <div className="overview-metrics">
      {Array.from({ length: 4 }, (_, index) => (
        <div className="panel skeleton-metric" key={index}><span /><span /><span /></div>
      ))}
    </div>
    <div className="overview-grid">
      <div className="panel"><div className="skeleton-title" /><Rows count={4} /></div>
      <div className="panel">
        <div className="skeleton-title" />
        <div className="skeleton-coverage"><span /><Rows count={4} /></div>
      </div>
    </div>
  </>;
}

type Layout = "overview" | "connections" | "list" | "table" | "drawer";

/** Announce the request once. The shapes reserve space without inventing records or progress. */
export function LoadingState({ label, layout }: { label: string; layout: Layout }) {
  return (
    <div className={`loading-view loading-${layout}`}>
      <LoadingStatus label={label} />
      <div className="skeleton" aria-hidden="true">
        {layout === "overview" ? <OverviewSkeleton /> : layout === "connections" ? (
          <>
            <div className="panel"><div className="skeleton-title" /><Rows count={3} /></div>
            <div className="panel"><div className="skeleton-title" /><Rows count={4} /></div>
          </>
        ) : layout === "table" ? <Rows count={3} /> : (
          <div className="panel"><div className="skeleton-title" /><Rows count={layout === "drawer" ? 4 : 6} /></div>
        )}
      </div>
    </div>
  );
}

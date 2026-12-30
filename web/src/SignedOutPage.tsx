import { Mountain } from "lucide-react";
import AgentAccessPreview from "./AgentAccessPreview";
import SignedOutPanel from "./SignedOutPanel";

/** What Denali does on the left, signing in or asking for access on the right. On a phone, signing in comes first. */
export default function SignedOutPage({ unavailable }: { unavailable: boolean }) {
  return <div className="signed-out">
    <div className="signed-out-grid">
      <header className="signed-out-intro">
        <div className="signed-out-brand"><span><Mountain aria-hidden /></span>Denali</div>
        <p className="signed-out-headline">Know what your AI agents can do.</p>
        <p className="signed-out-summary">Denali finds the AI agents and apps in your code and cloud, maps what each one can reach, and flags what puts you at risk.</p>
      </header>
      <main className="signed-out-main"><SignedOutPanel unavailable={unavailable} /></main>
      <AgentAccessPreview />
      <footer className="signed-out-sources">
        <p>Connects with read-only access to GitHub, Azure Repos, AWS, Azure, Google Cloud, Microsoft Entra and Google Workspace.</p>
      </footer>
    </div>
  </div>;
}

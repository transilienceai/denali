import DenaliBrand from "./DenaliBrand";
import SignedOutPanel from "./SignedOutPanel";
import WhatDenaliFinds from "./WhatDenaliFinds";

/** What Denali finds, and beside it signing in or asking for access. On a phone it is a band above the form. */
export default function SignedOutPage({ unavailable }: { unavailable: boolean }) {
  return <div className="signed-out">
    <WhatDenaliFinds />
    <main className="signed-out-main">
      <DenaliBrand />
      <SignedOutPanel unavailable={unavailable} />
    </main>
  </div>;
}

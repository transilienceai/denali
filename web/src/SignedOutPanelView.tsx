import { CircleAlert, CircleCheck, Info, LoaderCircle } from "lucide-react";
import type { ComponentProps, FormEvent, InputHTMLAttributes, MouseEvent, ReactNode, Ref } from "react";
import type { AccessRequestErrors } from "./accessRequest";
import { LoadingStatus } from "./LoadingState";

/** What the panel shows. `SignedOutPanel` decides which. */
export type PanelState =
  | { step: "sign-in"; email: string; emailError?: string; notice?: string; busy?: "google" | "microsoft" | "email"; unavailable?: boolean }
  | { step: "code"; email: string; code: string; error?: string; busy?: "check" | "resend"; canResend: boolean; resent?: boolean }
  | { step: "no-account" }
  | {
    step: "request"; email: string; domain: string;
    /** The domain still is what the email suggested. */
    domainFromEmail: boolean;
    errors: AccessRequestErrors;
    alert?: "not-confirmed" | { tooMany: string };
    busy?: boolean;
  }
  | { step: "sent"; email: string; domain: string }
  | { step: "returning" }
  | { step: "invitation"; failed?: string }
  | { step: "link-failed" };

export type PanelActions = {
  typeEmail(value: string): void;
  typeCode(value: string): void;
  typeDomain(value: string): void;
  continueWith(provider: "google" | "microsoft"): void;
  sendCode(): void;
  resendCode(): void;
  checkCode(): void;
  sendRequest(): void;
  openSignIn(): void;
  openRequest(): void;
  acceptInvitation(): void;
  reload(): void;
};

const SUPPORT_EMAIL = "support@transilience.ai";

export function SignedOutPanelView({ state, actions, ref }: { state: PanelState; actions: PanelActions; ref?: Ref<HTMLDivElement> }) {
  return <SignedOutPanelFrame ref={ref} onClickCapture={ignoreSecondClick} otherWay={<OtherWay state={state} actions={actions} />}>
    {/* A new step gets new elements, so nothing keeps the focus or text of the last one. */}
    <Step key={state.step} state={state} actions={actions} />
  </SignedOutPanelFrame>;
}

/** A double click is one click. Its second half would press whatever the new step has in that place. */
function ignoreSecondClick(event: MouseEvent) {
  if (event.detail < 2) return;
  event.preventDefault();
  event.stopPropagation();
}

/** One step, and the other way along the bottom. */
export function SignedOutPanelFrame({ children, otherWay, ...panel }: {
  children: ReactNode; otherWay?: ReactNode; ref?: Ref<HTMLDivElement>; onClickCapture?: (event: MouseEvent) => void;
}) {
  return <div className="signed-out-panel" {...panel}>
    <div className="signed-out-step"><div>{children}</div></div>
    {otherWay}
  </div>;
}

function Step({ state, actions }: { state: PanelState; actions: PanelActions }) {
  switch (state.step) {
    case "sign-in":
      return <>
        <Heading title="Sign in to Denali"><span className="signed-out-wide">It&apos;s invite-only. </span>Use the account your organization invited.</Heading>
        {state.unavailable ? <>
          <Problem>Sign-in didn&apos;t load. Check your connection and reload the page.</Problem>
          <Action onClick={actions.reload}>Reload</Action>
        </> : <>
          {state.notice && <Problem>{state.notice}</Problem>}
          <div className="signed-out-actions signed-out-providers">
            <Action icon="google-workspace" working={state.busy === "google"} disabled={Boolean(state.busy)} onClick={() => actions.continueWith("google")}><With provider="Google" /></Action>
            <Action icon="microsoft" working={state.busy === "microsoft"} disabled={Boolean(state.busy)} onClick={() => actions.continueWith("microsoft")}><With provider="Microsoft" /></Action>
          </div>
          <div className="signed-out-or">or</div>
          <Form onSubmit={actions.sendCode}>
            <EmailField value={state.email} error={state.emailError} readOnly={Boolean(state.busy)} onChange={actions.typeEmail} />
            <Action type="submit" primary working={state.busy === "email"} disabled={Boolean(state.busy)}>Continue</Action>
          </Form>
        </>}
      </>;

    case "code":
      return <>
        <Heading title="Check your email">Enter the 6-digit code sent to <strong>{state.email}</strong>.</Heading>
        <Form onSubmit={actions.checkCode}>
          <Field
            id="signed-out-code" label="Code" error={state.error} announceHint
            hint={`${state.resent ? "New code sent. " : ""}Not there yet? Check your spam folder, or send a new code after 30 seconds.`}
            // No maxLength: it would cut the last digit off a code pasted as "123 456".
            type="text" inputMode="numeric" autoComplete="one-time-code" className="signed-out-code"
            value={state.code} readOnly={Boolean(state.busy)} onChange={actions.typeCode}
          />
          <div className="signed-out-actions">
            <Action type="submit" primary working={state.busy === "check"} disabled={Boolean(state.busy)}>Sign in</Action>
            <Action working={state.busy === "resend"} disabled={Boolean(state.busy) || !state.canResend} onClick={actions.resendCode}>Send a new code</Action>
          </div>
        </Form>
      </>;

    case "no-account":
      return <>
        <Info className="signed-out-mark" aria-hidden />
        <Heading title="No account yet">Denali is invite-only. If you&apos;ve been invited, open the link in your invitation email first. If not, request access.</Heading>
        <Action primary onClick={actions.openRequest}>Request access</Action>
      </>;

    case "request": {
      const notConfirmed = state.alert === "not-confirmed";
      return <>
        <Heading title="Request access">{!notConfirmed && "Every request is reviewed. If yours is approved, an invitation arrives at this address."}</Heading>
        {notConfirmed && <Problem title="Your request wasn't confirmed">
          It may not have been sent. Try again, or email <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a>.
        </Problem>}
        {typeof state.alert === "object" && <Problem>{state.alert.tooMany}</Problem>}
        <Form onSubmit={actions.sendRequest}>
          <EmailField value={state.email} error={state.errors.email} readOnly={state.busy} onChange={actions.typeEmail} />
          <Field
            id="signed-out-domain" label="Company domain" error={state.errors.domain}
            hint={state.domainFromEmail ? "Filled in from your email. Change it if your company uses another domain." : undefined}
            type="text" inputMode="url" autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="yourcompany.com"
            value={state.domain} readOnly={state.busy} onChange={actions.typeDomain}
          />
          <Action type="submit" primary working={state.busy} disabled={state.busy}>{notConfirmed ? "Try again" : "Send request"}</Action>
        </Form>
      </>;
    }

    case "sent":
      return <>
        <CircleCheck className="signed-out-mark is-good" aria-hidden />
        <Heading title="Request sent">If it&apos;s approved, an invitation arrives by email.</Heading>
        <dl className="signed-out-receipt">
          <dt>Invitation to</dt><dd>{state.email}</dd>
          <dt>Domain</dt><dd>{state.domain}</dd>
        </dl>
      </>;

    case "returning":
      return <><LoadingStatus label="Signing you in…" /><SecurityCheck /></>;

    case "invitation":
      return <>
        {state.failed ? <>
          <Problem>{state.failed}</Problem>
          <Action primary onClick={actions.acceptInvitation}>Try again</Action>
        </> : <LoadingStatus label="Accepting your invitation…" />}
        <SecurityCheck />
      </>;

    case "link-failed":
      return <>
        <Info className="signed-out-mark" aria-hidden />
        <Heading title="This invitation link doesn't work">It may have expired or already been used. If you&apos;ve used it before, sign in. If not, ask whoever invited you to send a new one.</Heading>
        <Action primary onClick={actions.openSignIn}>Sign in</Action>
      </>;
  }
}

/** The other way, always in the same place. Steps that finish on their own have none. */
function OtherWay({ state, actions }: { state: PanelState; actions: PanelActions }) {
  const toRequest = ["Request access", actions.openRequest] as const;
  const toSignIn = ["Sign in", actions.openSignIn] as const;
  const way = {
    "sign-in": ["No invitation yet?", ...toRequest, "Every request is reviewed."],
    code: ["Wrong email?", "Change email", actions.openSignIn],
    "no-account": ["Invited under another email?", ...toSignIn],
    request: ["Already invited?", ...toSignIn],
    sent: ["Already invited?", ...toSignIn],
    "link-failed": ["No invitation yet?", ...toRequest],
    returning: null,
    invitation: null,
  } satisfies Record<PanelState["step"], readonly [question: string, action: string, onClick: () => void, note?: string] | null>;
  const shown: readonly [string, string, () => void, string?] | null = way[state.step];
  if (!shown) return null;
  const [question, action, onClick, note] = shown;
  return <div className="signed-out-other">
    <div><p>{question}</p>{note && <small className="signed-out-wide">{note}</small>}</div>
    <button type="button" className="signed-out-button" onClick={onClick}>{action}</button>
  </div>;
}

function Heading({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="signed-out-heading">
    {/* The panel moves the focus here when the step changes. */}
    <h1 tabIndex={-1}>{title}</h1>
    {children && <p>{children}</p>}
  </div>;
}

function Problem({ title, children }: { title?: string; children: ReactNode }) {
  return <div role="alert" className="signed-out-problem">
    <CircleAlert aria-hidden />
    <p>{title && <strong>{title}</strong>}{children}</p>
  </div>;
}

/** Our own messages instead of the browser's. */
function Form({ onSubmit, children }: { onSubmit: () => void; children: ReactNode }) {
  return <form className="signed-out-form" noValidate onSubmit={(event: FormEvent) => { event.preventDefault(); onSubmit(); }}>{children}</form>;
}

function Field({ id, label, error, hint, announceHint, onChange, ...input }: {
  id: string; label: string; error?: string; hint?: string;
  /** Read the hint out when its text changes. */
  announceHint?: boolean;
  onChange: (value: string) => void;
} & Omit<InputHTMLAttributes<HTMLInputElement>, "id" | "onChange">) {
  const note = error ?? hint;
  return <div className="signed-out-field">
    <label htmlFor={id}>{label}</label>
    <input
      id={id} onChange={(event) => onChange(event.target.value)} aria-invalid={error ? true : undefined}
      aria-describedby={note ? `${id}-note` : undefined} {...input}
    />
    {/* A new element for an error, because screen readers announce an alert when it appears. */}
    {note && <p key={error ? "error" : "hint"} id={`${id}-note`} role={error ? "alert" : announceHint ? "status" : undefined}>{note}</p>}
  </div>;
}

function EmailField(props: { value: string; error?: string; readOnly?: boolean; onChange: (value: string) => void }) {
  return <Field id="signed-out-email" label="Work email" type="email" autoComplete="email" placeholder="you@yourcompany.com" {...props} />;
}

/** A full-width button. The spinner takes the icon's place while it works. */
function Action({ primary, working, icon, children, ...button }: ComponentProps<"button"> & { primary?: boolean; working?: boolean; icon?: string }) {
  return <button type="button" {...button} className={`signed-out-button is-wide${primary ? " is-primary" : ""}`}>
    {working ? <LoaderCircle className="spin" aria-hidden /> : icon && <img src={`/provider-icons/${icon}.svg`} alt="" />}{children}
  </button>;
}

/** A phone has two of these side by side, and shows only the name. */
const With = ({ provider }: { provider: string }) => <span><span className="signed-out-with">Continue with </span>{provider}</span>;

/** Clerk puts its bot check here whenever it creates an account. It can ask the person to act, so it is visible. */
const SecurityCheck = () => <div id="clerk-captcha" className="signed-out-security-check" />;

import { SignIn, SignUp, useClerk } from "@clerk/react";
import { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { accessRequestErrors, domainFromEmail, emailAddress, EMAIL_MESSAGE, type AccessRequestErrors } from "./accessRequest";
import { api } from "./api";
import { SignedOutPanelFrame, SignedOutPanelView, type PanelActions, type PanelState } from "./SignedOutPanelView";
import {
  CODE_LENGTH, acceptInvitation, awaitedCode, finishProvider, resendCode, startWithEmail, startWithProvider, submitCode,
  type ClerkClient, type InvitationResult,
} from "./signInFlow";
import { refusalFor } from "./signInRefusals";
import { REQUEST_ACCESS_PATH, signedOutEntry, type Invitation, type SignedOutEntry } from "./signedOutEntry";

/** Clerk's own pause between two codes. */
const RESEND_PAUSE_MS = 30_000;
/** How long Clerk gets to open a session before the page is loaded anew. */
const OPEN_LIMIT_MS = 10_000;

/** A step, with only what it alone knows. */
type Step =
  | { step: "code"; email: string; emailAddressId: string }
  | { step: "sent"; email: string; domain: string }
  | { step: "invitation"; invitation: Invitation }
  | { step: "sign-in" | "no-account" | "request" | "returning" | "link-failed" };
/** What there is to say about the last try. */
type News = {
  errors?: AccessRequestErrors & { code?: string };
  notice?: string;
  resent?: boolean;
  request?: "not-confirmed" | { tooMany: string };
  failed?: string;
};
type Work = "google" | "microsoft" | "email" | "check" | "resend" | "request" | "open";
type Answer = InvitationResult | { kind: "start" | "code-resent" | "leaving" };
/** Whether the visitor still waits for this answer. */
type Wanted = () => boolean;
type OurEntry = Exclude<SignedOutEntry, { kind: "clerk" }>;

const NOT_ACCEPTED = "Your invitation wasn't accepted yet. Try again.";
/** Only Clerk's name for it. Never an email, a ticket or a token. */
const logRefusal = (code: string | null) => console.warn("[sign-in]", code ?? "no answer");

const entryNow = () => signedOutEntry(window.location);
const stepAt = (entry: OurEntry): Step =>
  entry.kind === "invitation" ? { step: "invitation", invitation: entry.invitation } : { step: entry.kind };
/** The step that an entry which follows Sign in was made for. The browser keeps it when the page is loaded anew. */
const afterSignIn = () => (window.history.state as { afterSignIn?: Step["step"] } | null)?.afterSignIn;

/** The right side of the signed-out page. `unavailable`: Clerk didn't load, so nobody can sign in. */
export default function SignedOutPanel({ unavailable }: { unavailable: boolean }) {
  const [entry] = useState(entryNow);
  if (entry.kind !== "clerk") return <Steps entry={entry} unavailable={unavailable} />;
  return <SignedOutPanelFrame>
    <div className="signed-out-clerk">
      {entry.component === "sign-in"
        ? <SignIn routing="path" path="/sign-in" />
        : <SignUp routing="path" path="/sign-up" signInUrl="/" />}
    </div>
  </SignedOutPanelFrame>;
}

/** Decides which step shows, and does what its controls say. */
function Steps({ entry, unavailable }: { entry: OurEntry; unavailable: boolean }) {
  const clerk = useClerk();
  const panel = useRef<HTMLDivElement>(null);

  const [now, setNow] = useState<Step>(() => stepAt(entry));
  /** The same as `now`, for an answer that comes long after the click that asked. */
  const current = useRef(now);
  const [news, setNews] = useState<News>({});
  const [work, setWork] = useState<Work | null>(null);

  // What was typed belongs to the page and not to a step, so that every step and Back keep it.
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  /** Null while the company domain follows the email. */
  const [typedDomain, setTypedDomain] = useState<string | null>(null);
  const domain = typedDomain ?? domainFromEmail(email);

  /** Shows a step, and moves the keyboard and screen readers to it. */
  function goTo(next: Step) {
    current.current = next;
    unopened.current = null; // Whoever signs in from another step may be someone else.
    flushSync(() => { setNow(next); setNews({}); });
    focus("h1");
  }
  /** Says something about the last try, and moves to the field that needs another look. */
  function say(next: News) {
    flushSync(() => setNews(next));
    focus('[aria-invalid="true"]');
  }
  function focus(selector: string) {
    panel.current?.querySelector<HTMLElement>(selector)?.focus();
  }

  // ---- One thing at a time ----

  /** What runs now. Moving on forgets it, so a late answer never moves the page under the visitor. */
  const running = useRef<object | null>(null);

  async function run(what: Work, task: (wanted: Wanted) => Promise<"leaving" | void>) {
    if (running.current) return; // A second press, faster than the button could switch off.
    const mine = running.current = {};
    const pressed = document.activeElement;
    setWork(what);
    setNews({}); // A message that comes back unchanged would not be announced again.
    const ended = await task(() => running.current === mine);
    if (running.current !== mine || ended === "leaving") return;
    running.current = null;
    flushSync(() => setWork(null));
    // The browser took the focus away when the button was switched off.
    if (document.activeElement === document.body && pressed instanceof HTMLElement) pressed.focus();
  }
  function forget() {
    running.current = null;
    setWork(null);
  }

  // ---- Clerk ----

  /** Someone can have a session that still has something to do, and then counts as signed out. */
  const waitingSession = () => clerk.session ?? clerk.client?.signedInSessions[0];
  /** A session Clerk made that couldn't be opened. The next try opens it instead of asking for another. */
  const unopened = useRef<string | null>(null);

  const ask = (what: Work, question: (client: ClerkClient) => Promise<Answer>) => run(what, async (wanted) => {
    const made = unopened.current;
    const answer: Answer = made ? { kind: "signed-in", sessionId: made } : await question(clerk.client!).catch(refusalFor);
    // Someone who got in gets in, even after moving on.
    if (wanted() || answer.kind === "signed-in") return handle(answer, wanted);
  });

  async function handle(answer: Answer, wanted: Wanted): Promise<"leaving" | void> {
    switch (answer.kind) {
      case "leaving":
        return "leaving";
      case "signed-in":
        return openSession(answer.sessionId, wanted);
      case "already-signed-in": {
        const session = waitingSession();
        if (session) return openSession(session.id, wanted);
        // Only Clerk's server knows the session. Loading a page brings it here.
        window.location.assign("/");
        return "leaving";
      }
      case "clerk-step":
        // Clerk's server remembers how far the person got, so its component can go on from there.
        if (current.current.step === "sign-in") window.location.assign(answer.path);
        else window.location.replace(answer.path);
        return "leaving";
      case "code-sent":
        codeSent();
        return goOn({ step: "code", email: answer.email, emailAddressId: answer.emailAddressId });
      case "code-resent":
        codeSent();
        say({ resent: true });
        return focus("input");
      case "no-account":
      case "link-failed":
        return goOn({ step: answer.kind });
      case "try-again":
        logRefusal(answer.code);
        return say({ failed: answer.text ?? NOT_ACCEPTED });
      case "start":
        return goOn({ step: "sign-in" });
      case "message":
        logRefusal(answer.code);
        if (current.current.step === "code") {
          say({ errors: { code: answer.text } });
          return panel.current?.querySelector("input")?.select(); // Typing replaces the wrong code.
        }
        if (current.current.step !== "sign-in") goOn({ step: "sign-in" });
        return say({ notice: answer.text });
    }
  }

  /** Opens a session. Clerk then tells the whole page, and `SignInGate` shows Denali instead of this. */
  async function openSession(sessionId: string, wanted: Wanted): Promise<"leaving" | void> {
    let left = false;
    try {
      await Promise.race([
        clerk.setActive({
          session: sessionId,
          navigate: ({ session, decorateUrl }) => {
            left = true;
            const task = session.currentTask?.key;
            // In Safari, Clerk may answer with an address of its own that keeps the session alive.
            const address = decorateUrl(task ? `/sign-in/tasks/${task}` : "/");
            if (address === "/") window.history.replaceState(null, "", address);
            // Not `assign`: Back would bring this page back, still waiting.
            else window.location.replace(address);
          },
        }),
        new Promise((resolve) => { setTimeout(resolve, OPEN_LIMIT_MS); }),
      ]);
    } catch (error) {
      unopened.current = sessionId;
      return wanted() ? handle(refusalFor(error), wanted) : undefined;
    }
    // The session exists even if Clerk never came back, so loading the page works.
    if (!left) window.location.replace("/");
    return "leaving";
  }

  const accept = (invitation: Invitation) => ask("open", (client) => acceptInvitation(client, invitation));

  /** What a step does by itself. */
  async function arrive(at: Step) {
    if (at.step === "invitation") return accept(at.invitation);
    if (at.step === "returning") return ask("open", finishProvider);
    const session = waitingSession();
    if (session) {
      goTo({ step: "returning" });
      return run("open", (wanted) => openSession(session.id, wanted));
    }
    // The page was loaded anew, or Forward was pressed, and the code is still on its way.
    const waiting = afterSignIn() === "code" ? awaitedCode(clerk.client!) : null;
    if (!waiting) return;
    setEmail((typed) => typed || waiting.email);
    goTo({ step: "code", ...waiting });
  }

  // ---- Codes ----

  const [codesSent, setCodesSent] = useState(0);
  /** The last code whose pause is over. */
  const [rested, setRested] = useState(0);
  useEffect(() => {
    const timer = setTimeout(() => setRested(codesSent), RESEND_PAUSE_MS);
    return () => clearTimeout(timer);
  }, [codesSent]);
  function codeSent() {
    setCode("");
    setCodesSent((count) => count + 1);
  }
  const check = (typed: string) => ask("check", (client) => submitCode(client, typed));

  // ---- The address, and Back ----

  /**
   * Goes on from Sign in, with an entry of its own in the browser's history, so
   * that Back returns to Sign in. An invitation or a return from Google is used
   * up by now: its address is replaced, and neither Back nor a refresh opens it again.
   */
  function goOn(next: Step) {
    const { kind } = entryNow();
    if (kind === "returning" || kind === "invitation") window.history.replaceState({}, "", "/");
    else if (current.current.step === "sign-in") window.history.pushState({ afterSignIn: next.step }, "", window.location.href);
    goTo(next);
  }

  /** The last request that was confirmed. Forward shows it again, instead of a form that looks unsent. */
  const sent = useRef<Extract<Step, { step: "sent" }> | null>(null);

  const arrived = useRef(false);
  useEffect(() => {
    // React runs effects twice in development, and an invitation works only once.
    if (arrived.current || unavailable) return;
    arrived.current = true;
    // Not inside the effect, where `goTo` couldn't show the next step before it moves the focus there.
    queueMicrotask(() => { void arrive(now); });
  });

  /** Back and Forward: shows the step that belongs to the address. */
  function follow() {
    const there = entryNow();
    if (there.kind === "clerk") return window.location.reload();
    const next = there.kind === "request" && sent.current ? sent.current : stepAt(there);
    forget();
    goTo(next);
    if (!unavailable) void arrive(next);
  }
  const live = useRef({ follow, forget });
  live.current = { follow, forget };
  useEffect(() => {
    const onBack = () => live.current.follow();
    /** Going back to it, a browser can show the page exactly as it was left: waiting. */
    const onShow = ({ persisted }: PageTransitionEvent) => {
      if (!persisted) return;
      const { step } = current.current;
      if (step === "returning" || step === "invitation") window.location.reload(); // These have no buttons to go on with.
      else live.current.forget();
    };
    window.addEventListener("popstate", onBack);
    window.addEventListener("pageshow", onShow);
    return () => {
      window.removeEventListener("popstate", onBack);
      window.removeEventListener("pageshow", onShow);
    };
  }, []);

  // ---- What the controls do ----

  const clearError = (field: "email" | "code" | "domain") =>
    setNews((old) => ({ ...old, errors: { ...old.errors, [field]: undefined } }));

  const actions: PanelActions = {
    typeEmail(value) {
      setEmail(value);
      clearError("email");
      if (typedDomain === null) clearError("domain"); // It just changed too.
    },
    typeDomain(value) {
      setTypedDomain(value);
      clearError("domain");
    },
    typeCode(value) {
      const digits = value.replace(/\D/g, "").slice(0, CODE_LENGTH);
      setCode(digits);
      clearError("code");
      if (digits.length === CODE_LENGTH && digits !== code) void check(digits);
    },
    continueWith(provider) {
      void ask(provider, async (client) => (
        await startWithProvider(client, `oauth_${provider}`, window.location.origin) ?? { kind: "leaving" }
      ));
    },
    sendCode() {
      const address = emailAddress(email);
      if (address) void ask("email", (client) => startWithEmail(client, address));
      else say({ errors: { email: EMAIL_MESSAGE } });
    },
    checkCode() {
      void check(code);
    },
    resendCode() {
      if (now.step !== "code") return;
      void ask("resend", async (client) => await resendCode(client, now.emailAddressId) ?? { kind: "code-resent" });
    },
    sendRequest() {
      const errors = accessRequestErrors({ email, domain });
      if (errors) return say({ errors });
      void run("request", async (wanted) => {
        const answer = await api.requestAccess({ email, domain });
        if (answer.kind === "sent") sent.current = { step: "sent", email: answer.email, domain: answer.domain };
        if (!wanted()) return;
        switch (answer.kind) {
          case "sent": return goTo(sent.current!);
          case "fields": return say({ errors: answer.errors });
          case "too-many": return say({ request: { tooMany: answer.message } });
          case "not-confirmed": return say({ request: "not-confirmed" });
        }
      });
    },
    openSignIn() {
      if (afterSignIn()) return window.history.back(); // `follow` shows it.
      forget();
      if (entryNow().kind === "request") window.history.pushState({}, "", "/");
      goTo({ step: "sign-in" });
    },
    openRequest() {
      forget();
      sent.current = null;
      // Code and No account give their place in the history to Request.
      const method = afterSignIn() ? "replaceState" : "pushState";
      window.history[method]({ afterSignIn: "request" }, "", REQUEST_ACCESS_PATH);
      goTo({ step: "request" });
    },
    acceptInvitation() {
      if (unavailable) window.location.reload();
      else if (now.step === "invitation") void accept(now.invitation);
    },
    reload() {
      window.location.reload();
    },
  };

  const working = <Some extends Work>(...these: Some[]) => these.find((one) => one === work);
  const state = ((): PanelState => {
    switch (now.step) {
      case "sign-in":
        return { step: "sign-in", email, emailError: news.errors?.email, notice: news.notice, busy: working("google", "microsoft", "email"), unavailable };
      case "code":
        return { step: "code", email: now.email, code, error: news.errors?.code, busy: working("check", "resend"), canResend: rested === codesSent, resent: news.resent };
      case "request":
        return {
          step: "request", email, domain, domainFromEmail: typedDomain === null && domain !== "",
          errors: { email: news.errors?.email, domain: news.errors?.domain }, alert: news.request, busy: work === "request",
        };
      case "returning":
        return unavailable ? { step: "sign-in", email, unavailable } : { step: "returning" };
      case "invitation":
        return { step: "invitation", failed: news.failed ?? (unavailable ? NOT_ACCEPTED : undefined) };
      case "sent":
        return now;
      default:
        return { step: now.step };
    }
  })();

  return <SignedOutPanelView ref={panel} state={state} actions={actions} />;
}

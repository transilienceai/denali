/**
 * Clerk's browser client, as far as the sign-in page uses it. It behaves like
 * the real one in the two ways that are easy to get wrong:
 *
 * - After every answer, also a refusal, the client holds NEW `signIn` and
 *   `signUp` objects. An object someone kept only changes when its own call
 *   succeeds.
 * - Offline, a call resolves without an answer. It doesn't fail.
 */
type Verification = {
  status: string | null; strategy?: string | null; expireAt?: Date | null;
  error: { code: string; meta?: { sessionId?: string } } | null;
};
export type SignInState = {
  status: string | null;
  identifier: string | null;
  supportedFirstFactors: { strategy: string; emailAddressId?: string; safeIdentifier?: string }[] | null;
  createdSessionId: string | null;
  firstFactorVerification: Verification;
};
export type SignUpState = {
  status: string | null;
  missingFields: string[];
  unverifiedFields: string[];
  protectCheck: object | null;
  createdSessionId: string | null;
  verifications: { externalAccount: Verification };
};
export type Call =
  | "signIn.create" | "signIn.prepareFirstFactor" | "signIn.attemptFirstFactor" | "signIn.authenticateWithRedirect"
  | "signUp.create";
/** The state Clerk answers with, and whether the answer is a refusal. */
export type Answer = { signIn?: Partial<SignInState>; signUp?: Partial<SignUpState>; refuse?: unknown } | "offline";

const NOTHING_YET: Verification = { status: null, strategy: null, expireAt: null, error: null };

/** A request Clerk refused, in the shape of its `ClerkAPIResponseError`. */
export function clerkError(code: string, status = 422) {
  return Object.assign(new Error("Clerk's own wording"), {
    code: "api_response_error", status, errors: [{ code, message: "Clerk's own wording" }],
  });
}

/** What an attempt remembers of a call that worked: who signs in, and that Clerk waits for the code it sent. */
function noted(name: Call, params: unknown): Partial<SignInState> {
  const { identifier = null, strategy } = params as { identifier?: string; strategy?: string };
  if (name === "signIn.create") return { identifier };
  if (name === "signIn.prepareFirstFactor") return { firstFactorVerification: { status: "unverified", strategy, error: null } };
  return {};
}

export function fakeClerkClient(
  answers: Partial<Record<Call, Answer | Answer[] | (() => Answer | Promise<Answer>)>> = {},
  start: { signIn?: Partial<SignInState>; signUp?: Partial<SignUpState> } = {},
) {
  const calls: [Call, unknown][] = [];
  const queues = new Map(Object.entries(answers).map(([name, answer]) => [name, Array.isArray(answer) ? [...answer] : answer]));

  async function call<T extends object>(name: Call, params: unknown, kept: T): Promise<T> {
    calls.push([name, params]);
    const planned = queues.get(name);
    const answer = Array.isArray(planned) ? planned.shift() : typeof planned === "function" ? await planned() : planned;
    if (!answer) throw new Error(`The test expected no (further) ${name}`);
    if (answer === "offline") return kept;
    const before = { signIn: signInState(client.signIn), signUp: signUpState(client.signUp) };
    client.signIn = signIn({ ...before.signIn, ...(!answer.refuse && noted(name, params)), ...answer.signIn });
    client.signUp = signUp({ ...before.signUp, ...answer.signUp });
    if (answer.refuse) throw answer.refuse;
    return Object.assign(kept, name.startsWith("signIn") ? signInState(client.signIn) : signUpState(client.signUp));
  }

  const signIn = ({ firstFactorVerification, ...state }: Partial<SignInState> = {}) => {
    const resource = {
      status: null, identifier: null, supportedFirstFactors: null, createdSessionId: null, ...state,
      // Every answer is read afresh, and its dates with it.
      firstFactorVerification: firstFactorVerification ? { ...firstFactorVerification, expireAt: new Date() } : NOTHING_YET,
      create: (params: unknown) => call("signIn.create", params, resource),
      prepareFirstFactor: (params: unknown) => call("signIn.prepareFirstFactor", params, resource),
      attemptFirstFactor: (params: unknown) => call("signIn.attemptFirstFactor", params, resource),
      authenticateWithRedirect: async (params: unknown) => { await call("signIn.authenticateWithRedirect", params, resource); },
    } as SignInState & Record<"create" | "prepareFirstFactor" | "attemptFirstFactor", (params: unknown) => Promise<SignInState>>
      & { authenticateWithRedirect: (params: unknown) => Promise<void> };
    return resource;
  };
  const signUp = (state: Partial<SignUpState> = {}) => {
    const resource = {
      status: null, missingFields: [], unverifiedFields: [], protectCheck: null, createdSessionId: null,
      verifications: { externalAccount: NOTHING_YET }, ...state,
      create: (params: unknown) => call("signUp.create", params, resource),
    } as SignUpState & { create: (params: unknown) => Promise<SignUpState> };
    return resource;
  };
  const signInState = ({ status, identifier, supportedFirstFactors, createdSessionId, firstFactorVerification }: SignInState): SignInState =>
    ({ status, identifier, supportedFirstFactors, createdSessionId, firstFactorVerification });
  const signUpState = ({ status, missingFields, unverifiedFields, protectCheck, createdSessionId, verifications }: SignUpState): SignUpState =>
    ({ status, missingFields, unverifiedFields, protectCheck, createdSessionId, verifications });

  const client = { signIn: signIn(start.signIn), signUp: signUp(start.signUp) };
  return { client, calls };
}

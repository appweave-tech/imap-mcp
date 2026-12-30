import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { ACCESS_LABELS, ACCESS_LEVELS } from "@/lib/auth/access";
import { signInPath } from "@/lib/auth/browser";
import { isLoopback } from "@/lib/auth/clients";
import { CONNECT_PARAMS, readConnectRequest } from "@/lib/auth/connect-request";
import { answerConnectRequest } from "./actions";

export const dynamic = "force-dynamic";
export const metadata = { title: "Connect an app" };

export default async function AuthorizePage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const request = readConnectRequest(params);
  if ("error" in request) {
    return (
      <main className="container-narrow stack">
        <h1>Connect an app</h1>
        <p role="alert" className="alert alert-error">{request.error}</p>
      </main>
    );
  }

  const given = CONNECT_PARAMS.flatMap((name) => {
    const value = params[name];
    return typeof value === "string" ? [[name, value] as const] : [];
  });
  const session = await auth();
  if (!session?.authIdentity) {
    redirect(signInPath(`/authorize?${new URLSearchParams(given.map(([k, v]) => [k, v]))}`));
  }

  return (
    <main className="container-narrow">
      <form action={answerConnectRequest} className="card stack">
        {given.map(([name, value]) => (
          <input key={name} type="hidden" name={name} value={value} />
        ))}
        <div className="stack-sm stack">
          <h1 style={{ fontSize: 22 }}>Let “{request.client.name}” use your email?</h1>
          <p className="muted">
            You’re signed in as <strong>{session.user?.email}</strong>. The app will be connected at{" "}
            <strong>{new URL(request.redirectUri).host}</strong>. It chose its own name, so check that address.
          </p>
        </div>
        <p className="alert alert-warning">
          {isLoopback(request.redirectUri)
            ? "This is an app on your own computer. Only continue if you started this from that app just now."
            : "Only continue if you just added this connector in Claude. If a link brought you here, choose Cancel."}
        </p>
        <fieldset style={{ border: 0 }} className="stack-sm stack">
          <legend style={{ fontWeight: 600, marginBottom: 8 }}>What may it do?</legend>
          {ACCESS_LEVELS.map((level) => (
            <label key={level} className="choice">
              <input type="radio" name="access" value={level} defaultChecked={level === "draft"} />
              <span>
                <strong>{ACCESS_LABELS[level].label}</strong>
                <span className="muted" style={{ display: "block", fontSize: 14 }}>
                  {ACCESS_LABELS[level].detail}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        <p className="muted" style={{ fontSize: 14 }}>
          It can use every mailbox and exposed calendar you added here. It never sees your mailbox passwords. You
          can disconnect it at any time.
        </p>
        <div className="row" style={{ gap: 12 }}>
          <button type="submit" name="answer" value="allow" className="btn btn-primary">Allow</button>
          <button type="submit" name="answer" value="deny" className="btn btn-ghost">Cancel</button>
        </div>
      </form>
    </main>
  );
}

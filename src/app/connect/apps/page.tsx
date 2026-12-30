import Link from "next/link";
import { revalidatePath } from "next/cache";
import { ACCESS_LABELS, toAccessLevel } from "@/lib/auth/access";
import { listConnections, revokeConnection } from "@/lib/auth/oauth";
import { requireCurrentUserRowId } from "@/lib/auth/user";

export const dynamic = "force-dynamic";
export const metadata = { title: "Connected apps" };

async function disconnect(form: FormData) {
  "use server";
  const userId = await requireCurrentUserRowId();
  const id = form.get("id");
  if (typeof id === "string" && /^[0-9a-f-]{36}$/i.test(id)) await revokeConnection(userId, id);
  revalidatePath("/connect/apps");
}

const when = (date: Date) => `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;

export default async function ConnectedAppsPage() {
  const connections = await listConnections(await requireCurrentUserRowId());
  return (
    <div className="stack">
      <div>
        <h2 style={{ marginBottom: 6 }}>Connected apps</h2>
        <p className="muted">
          These apps can use your email. Disconnecting one stops it at once. To change what an app may do,
          disconnect it and connect it again.
        </p>
      </div>
      {connections.length === 0 && (
        <p className="card muted">
          No apps connected yet. <Link href="/connect">Connect Claude</Link>.
        </p>
      )}
      {connections.map((c) => {
        const access = toAccessLevel(c.access);
        return (
          <form key={c.id} action={disconnect} className="card row row-between" style={{ gap: 16 }}>
            <input type="hidden" name="id" value={c.id} />
            <div style={{ minWidth: 0 }}>
              <strong>{c.clientName}</strong>{" "}
              <span className="badge badge-soft">{access ? ACCESS_LABELS[access].label : "No access"}</span>
              <p className="muted" style={{ fontSize: 14 }}>
                {c.redirectHost} · connected {when(c.createdAt)} ·{" "}
                {c.lastUsedAt ? `last used ${when(c.lastUsedAt)}` : "not used yet"}
              </p>
            </div>
            <button type="submit" className="btn btn-ghost btn-sm">Disconnect</button>
          </form>
        );
      })}
    </div>
  );
}

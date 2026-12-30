/** Reads a token request: a form as OAuth asks for, or JSON. Values that aren't text are dropped. */
export async function readForm(req: Request): Promise<Record<string, string>> {
  const text = await req.text();
  if (text.length > 20_000) return {};
  if (!(req.headers.get("content-type") ?? "").includes("application/json")) {
    return Object.fromEntries(new URLSearchParams(text));
  }
  try {
    const body: unknown = JSON.parse(text);
    return Object.fromEntries(
      Object.entries(body ?? {}).filter((e): e is [string, string] => typeof e[1] === "string"),
    );
  } catch {
    return {};
  }
}

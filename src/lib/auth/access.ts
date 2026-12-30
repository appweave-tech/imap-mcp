/** What a connected app may do. Each level includes the ones before it. */
export const ACCESS_LEVELS = ["read", "draft", "full"] as const;
export type AccessLevel = (typeof ACCESS_LEVELS)[number];

export const ACCESS_LABELS: Record<AccessLevel, { label: string; detail: string }> = {
  read: { label: "Read only", detail: "Read and search email and calendars. Changes nothing." },
  draft: {
    label: "Read and draft",
    detail: "Also save drafts, mark, flag, move and copy messages, and create folders. Cannot send.",
  },
  full: {
    label: "Full access",
    detail: "Also send email as you, move messages to Trash, rename folders, and change or delete calendar events.",
  },
};

export function toAccessLevel(value: unknown): AccessLevel | null {
  return ACCESS_LEVELS.find((level) => level === value) ?? null;
}

export function allows(granted: AccessLevel, needed: AccessLevel): boolean {
  return ACCESS_LEVELS.indexOf(granted) >= ACCESS_LEVELS.indexOf(needed);
}

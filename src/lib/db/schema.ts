import {
  pgTable,
  uuid,
  text,
  integer,
  boolean,
  timestamp,
  jsonb,
  index,
  uniqueIndex,
} from "drizzle-orm/pg-core";
import type { WritingStyle } from "@/lib/writing-style";

export const users = pgTable(
  "users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    // Keep the existing column so deployments can reuse their database.
    authIdentity: text("clerk_user_id").notNull(),
    email: text("email"),
    // The role ZITADEL last confirmed, and when. See src/lib/auth/permission.ts.
    verifiedRole: text("verified_role"),
    verifiedAt: timestamp("verified_at", { withTimezone: true }),
    // Lets us ask ZITADEL again without the person signing in. Encrypted like mailbox passwords.
    refreshTokenEnc: text("refresh_token_enc"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [uniqueIndex("users_clerk_user_id_idx").on(t.authIdentity)],
);

export const mailAccounts = pgTable(
  "mail_accounts",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    label: text("label").notNull(),
    email: text("email").notNull(),
    fromName: text("from_name"),
    imapHost: text("imap_host").notNull(),
    imapPort: integer("imap_port").notNull(),
    imapSecure: boolean("imap_secure").notNull().default(true),
    imapUser: text("imap_user").notNull(),
    imapPasswordEnc: text("imap_password_enc").notNull(),
    smtpHost: text("smtp_host").notNull(),
    smtpPort: integer("smtp_port").notNull(),
    smtpSecure: boolean("smtp_secure").notNull().default(true),
    smtpUser: text("smtp_user").notNull(),
    smtpPasswordEnc: text("smtp_password_enc").notNull(),
    signatureHtml: text("signature_html"),
    writingStyle: jsonb("writing_style").$type<WritingStyle>(),
    isDefault: boolean("is_default").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [index("mail_accounts_user_id_idx").on(t.userId)],
);

/** One row per app a person allowed. Disconnecting it stops every token it holds. */
export const oauthConnections = pgTable(
  "oauth_connections",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    clientId: text("client_id").notNull(),
    clientName: text("client_name").notNull(),
    redirectHost: text("redirect_host").notNull(),
    // An AccessLevel. Anything else is refused.
    access: text("access").notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [index("oauth_connections_user_id_idx").on(t.userId)],
);

export const oauthAuthCodes = pgTable(
  "oauth_codes",
  {
    codeHash: text("code_hash").primaryKey(),
    connectionId: uuid("connection_id")
      .notNull()
      .references(() => oauthConnections.id, { onDelete: "cascade" }),
    redirectUri: text("redirect_uri").notNull(),
    codeChallenge: text("code_challenge").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    consumedAt: timestamp("consumed_at", { withTimezone: true }),
  },
  (t) => [index("oauth_codes_connection_id_idx").on(t.connectionId)],
);

export const oauthTokens = pgTable(
  "oauth_connection_tokens",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    connectionId: uuid("connection_id")
      .notNull()
      .references(() => oauthConnections.id, { onDelete: "cascade" }),
    accessTokenHash: text("access_token_hash").notNull(),
    refreshTokenHash: text("refresh_token_hash").notNull(),
    accessExpiresAt: timestamp("access_expires_at", { withTimezone: true }).notNull(),
    refreshExpiresAt: timestamp("refresh_expires_at", { withTimezone: true }).notNull(),
    replacedAt: timestamp("replaced_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [
    uniqueIndex("oauth_connection_tokens_access_idx").on(t.accessTokenHash),
    uniqueIndex("oauth_connection_tokens_refresh_idx").on(t.refreshTokenHash),
    index("oauth_connection_tokens_connection_id_idx").on(t.connectionId),
  ],
);

export const calendarAccounts = pgTable(
  "calendar_accounts",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    label: text("label").notNull(),
    caldavUrl: text("caldav_url").notNull(),
    username: text("username").notNull(),
    passwordEnc: text("password_enc").notNull(),
    defaultCalendarUrl: text("default_calendar_url"),
    // Calendars MCP clients may use. null exposes all of them, also future ones.
    exposedCalendarUrls: text("exposed_calendar_urls").array(),
    color: text("color"),
    isDefault: boolean("is_default").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [index("calendar_accounts_user_id_idx").on(t.userId)],
);

export type User = typeof users.$inferSelect;
export type MailAccount = typeof mailAccounts.$inferSelect;
export type NewMailAccount = typeof mailAccounts.$inferInsert;
export type CalendarAccount = typeof calendarAccounts.$inferSelect;
export type NewCalendarAccount = typeof calendarAccounts.$inferInsert;

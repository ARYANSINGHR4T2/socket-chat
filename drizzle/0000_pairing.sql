CREATE TABLE pairing (
  room TEXT PRIMARY KEY NOT NULL,
  owner_digest TEXT NOT NULL,
  guest_digest TEXT,
  offer TEXT,
  answer TEXT,
  expires INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX pairing_expiry ON pairing (expires);

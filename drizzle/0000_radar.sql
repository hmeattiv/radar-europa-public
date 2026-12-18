CREATE TABLE incidents (id TEXT PRIMARY KEY, record TEXT NOT NULL, changed TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE signals (url TEXT PRIMARY KEY, title TEXT NOT NULL, published TEXT, tags TEXT NOT NULL, hash TEXT NOT NULL, source TEXT NOT NULL, first_seen TEXT NOT NULL, changed TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE feeds (name TEXT PRIMARY KEY, attempt TEXT, success TEXT, count INTEGER NOT NULL DEFAULT 0, error TEXT);
--> statement-breakpoint
CREATE TABLE kev (cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, added TEXT);
--> statement-breakpoint
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

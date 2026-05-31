CREATE TABLE "users" (
	"uid" serial PRIMARY KEY,
	"login" text NOT NULL UNIQUE,
	"password" text NOT NULL,
	"created_at" timestamp DEFAULT now(),
	"last_login" timestamp DEFAULT now()
);

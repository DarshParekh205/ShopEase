CREATE TYPE "auth_user_role" AS ENUM ('CUSTOMER', 'STAFF', 'ADMIN');

CREATE TABLE "users" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "name" VARCHAR(120) NOT NULL,
  "email" VARCHAR(254) NOT NULL,
  "password_hash" VARCHAR(255),
  "google_subject" VARCHAR(255),
  "role" "auth_user_role" NOT NULL DEFAULT 'CUSTOMER',
  "email_verified_at" TIMESTAMPTZ(6),
  "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "users_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "users_email_key" UNIQUE ("email"),
  CONSTRAINT "users_google_subject_key" UNIQUE ("google_subject"),
  CONSTRAINT "users_email_lowercase" CHECK ("email" = lower("email")),
  CONSTRAINT "users_auth_method_present" CHECK (
    "password_hash" IS NOT NULL OR "google_subject" IS NOT NULL
  )
);

CREATE OR REPLACE FUNCTION "set_users_updated_at"()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW."updated_at" = now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER "users_set_updated_at"
  BEFORE UPDATE ON "users"
  FOR EACH ROW
  EXECUTE FUNCTION "set_users_updated_at"();

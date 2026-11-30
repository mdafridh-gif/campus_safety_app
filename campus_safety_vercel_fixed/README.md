# Campus Safety — Vercel + Supabase demo

This version preserves the original frontend and routes requests to a Python Vercel function. No Render or Node package.json is required.

## Setup
1. In Supabase SQL Editor, run `setup_supabase.sql` in full. It creates a separate `campus_app_private` schema; it does not modify or migrate the original public tables. The original `schema.sql` is retained for reference only. Do not run it again.
2. In Supabase click Connect, select the transaction pooler connection string (port 6543). Replace the password placeholder with your database password (URL-encode special characters). Keep the URI private.
3. In Vercel project Settings > Environment Variables set `DATABASE_URL` to that URI, `ADMIN_EMAIL` to your chosen administrator email and `ADMIN_BOOTSTRAP_PASSWORD` to a new unique password of at least 12 characters. Set these for Production (and Preview only if needed). Optional `SOS_PHONE` should be a verified, authorized campus number; leave unset for demo testing. Do not use actual emergency numbers for testing.
4. Extract this ZIP. Upload its contents, including `api` and `public` folders, to the root of the existing GitHub repository. Remove the old root index.html, app.js and styles.css (new copies are in public). Keep the repo structure intact. Never commit passwords or database URL.
5. In Vercel choose Other framework, turn OFF custom Install Command override, and set Output Directory to public (or turn its override off to use vercel.json). Build command can be disabled or use the config's echo command. Root directory remains empty. Redeploy without cache.
6. Open https://YOUR-DEPLOYMENT.vercel.app/api/health. Expect {"ok":true,"database":"connected"}. A 404 means routing did not deploy; 503 means database settings/schema need attention. Check function logs if needed.
7. Sign in using the configured admin credentials once to create the administrator. Then remove ADMIN_BOOTSTRAP_PASSWORD from Vercel and redeploy. The stored hashed password remains valid. Test student registration with fictional data, login, SOS and administrator dashboard. No real calls or emergency response are guaranteed.

## Changes and limitations
- PostgreSQL uses a separate private schema because the original public schema and SQLite queries have different identifiers and columns. No existing rows are migrated. View new data in Supabase SQL Editor (e.g. SELECT id,name,role FROM campus_app_private.users;).
- Sessions and login attempt counts are database-backed; media bytes are stored in a private PostgreSQL table for this demo, with a 2 MiB file limit to fit Vercel request limits. Production should use private object storage, upload policies, retention and a dedicated least-privilege database role.
- Original classroom photo was not included in the uploaded ZIP; that endpoint remains unavailable unless a private image is supplied. No actual call delivery is verified. No institutional identity verification is implemented. Existing public tables are not secured by this migration; review their RLS settings separately.
- Python and JavaScript syntax checked locally; live Vercel routing and Supabase database operations have not been tested. Use fictional information only until end-to-end and security testing is complete. Not suitable for real emergency use.

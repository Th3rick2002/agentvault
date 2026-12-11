# AgentVault

AgentVault keeps environment secrets in a workspace and provisions them to developer tools and AI agents by role.

## Local setup

1. Copy `.env.example` to `.env.local` and set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`.
2. In Supabase Auth, enable only Google and GitHub providers and add `http://localhost:3000/auth/callback` to the allowed redirect URLs.
3. Apply `supabase/migrations/001_init.sql` to the project.
4. Run `pnpm install` and `pnpm dev`.

The landing screen includes a preview mode that works without Supabase credentials. The preview uses sample data and does not persist changes.

## OAuth providers

Configure each provider's OAuth client in Supabase Auth. The app redirects to `/auth/callback`, exchanges the authorization code for a Supabase session, and relies on the SSR middleware to refresh auth cookies.

## Database

The migration creates the workspace, member, secret, harness-token, and access-log tables, enables RLS, and adds the principal tables to Supabase Realtime. Server-side writes to `access_logs` are intended to use a trusted service-role client; never expose the service key to the browser.

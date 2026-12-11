-- AgentVault initial schema. Apply with `supabase db push`.
create extension if not exists pgcrypto;

create table public.workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) between 1 and 120),
  owner_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.workspace_members (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_email text not null,
  role text not null check (role in ('owner', 'dev', 'ai-agent')),
  status text not null default 'active' check (status in ('active', 'revoked')),
  created_at timestamptz not null default now(),
  constraint workspace_members_email_unique unique (workspace_id, user_email),
  constraint workspace_members_id_workspace_unique unique (id, workspace_id),
  constraint workspace_members_email_normalized check (user_email = lower(trim(user_email)))
);

create table public.env_secrets (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  key_name text not null check (key_name ~ '^[A-Z_][A-Z0-9_]*$'),
  encrypted_value text not null,
  environment text not null check (environment in ('dev', 'staging', 'prod')),
  is_enabled boolean not null default true,
  allowed_roles text[] not null default array['dev']::text[],
  created_at timestamptz not null default now(),
  constraint env_secrets_key_unique unique (workspace_id, environment, key_name),
  constraint env_secrets_roles_valid check (allowed_roles <@ array['dev', 'ai-agent']::text[])
);

create table public.harness_tokens (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  member_id uuid not null,
  label text not null check (length(trim(label)) between 1 and 120),
  role text not null check (role in ('dev', 'ai-agent')),
  token_prefix text not null,
  token_hash text not null unique,
  is_active boolean not null default true,
  last_used_at timestamptz,
  created_at timestamptz not null default now(),
  constraint harness_tokens_member_workspace foreign key (member_id, workspace_id)
    references public.workspace_members(id, workspace_id) on delete cascade
);

create table public.access_logs (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  token_label text not null,
  role text not null check (role in ('dev', 'ai-agent')),
  keys_requested text[] not null default '{}',
  status text not null check (status in ('granted', 'denied', 'disabled')),
  created_at timestamptz not null default now()
);

create index workspace_members_workspace_idx on public.workspace_members(workspace_id);
create index env_secrets_workspace_environment_idx on public.env_secrets(workspace_id, environment);
create index harness_tokens_workspace_idx on public.harness_tokens(workspace_id);
create index access_logs_workspace_created_idx on public.access_logs(workspace_id, created_at desc);

alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.env_secrets enable row level security;
alter table public.harness_tokens enable row level security;
alter table public.access_logs enable row level security;

create or replace function public.is_workspace_member(target_workspace uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.workspaces w where w.id = target_workspace and w.owner_id = (select auth.uid()))
  or exists (select 1 from public.workspace_members m where m.workspace_id = target_workspace
    and m.user_email = lower((select auth.jwt() ->> 'email')) and m.status = 'active');
$$;

create or replace function public.is_workspace_owner(target_workspace uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.workspaces w where w.id = target_workspace and w.owner_id = (select auth.uid()));
$$;

grant execute on function public.is_workspace_member(uuid) to authenticated;
grant execute on function public.is_workspace_owner(uuid) to authenticated;

create policy "workspace members can read workspaces" on public.workspaces
  for select to authenticated using (public.is_workspace_member(id));
create policy "authenticated users can create owned workspaces" on public.workspaces
  for insert to authenticated with check (owner_id = (select auth.uid()));
create policy "owners can update workspaces" on public.workspaces
  for update to authenticated using (owner_id = (select auth.uid())) with check (owner_id = (select auth.uid()));
create policy "owners can delete workspaces" on public.workspaces
  for delete to authenticated using (owner_id = (select auth.uid()));

create policy "members can read workspace members" on public.workspace_members
  for select to authenticated using (public.is_workspace_member(workspace_id));
create policy "owners manage workspace members" on public.workspace_members
  for all to authenticated using (public.is_workspace_owner(workspace_id)) with check (public.is_workspace_owner(workspace_id));
create policy "members can read secrets" on public.env_secrets
  for select to authenticated using (public.is_workspace_member(workspace_id));
create policy "owners manage secrets" on public.env_secrets
  for all to authenticated using (public.is_workspace_owner(workspace_id)) with check (public.is_workspace_owner(workspace_id));
create policy "members can read harness tokens" on public.harness_tokens
  for select to authenticated using (public.is_workspace_member(workspace_id));
create policy "owners manage harness tokens" on public.harness_tokens
  for all to authenticated using (public.is_workspace_owner(workspace_id)) with check (public.is_workspace_owner(workspace_id));
create policy "members can read access logs" on public.access_logs
  for select to authenticated using (public.is_workspace_member(workspace_id));
-- Trusted server code writes logs using the service role.

do $$
begin
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='env_secrets') then
    alter publication supabase_realtime add table public.env_secrets;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='workspace_members') then
    alter publication supabase_realtime add table public.workspace_members;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='harness_tokens') then
    alter publication supabase_realtime add table public.harness_tokens;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='access_logs') then
    alter publication supabase_realtime add table public.access_logs;
  end if;
end $$;

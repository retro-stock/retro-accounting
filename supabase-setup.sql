-- Retro Accounting: profiles + generic entries + RLS
-- Run this whole file once in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.acc_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  display_name text,
  role text not null default 'staff' check (role in ('admin','staff')),
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.acc_entries (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('daily','supplier','shipment','payment','supplier_return','expense','withdrawal','conversion','closing','settings')),
  data jsonb not null default '{}'::jsonb,
  created_by uuid references public.acc_profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists acc_entries_kind_idx on public.acc_entries(kind);

alter table public.acc_profiles enable row level security;
alter table public.acc_entries enable row level security;

-- Required: new Supabase projects do not auto-grant Data API access to
-- SQL-created tables. Without these, profile reads fail with 42501
-- (permission denied) even though RLS policies exist.
grant select, insert, update on public.acc_profiles to authenticated;
grant select, insert, update, delete on public.acc_entries to authenticated;

create or replace function public.acc_is_active() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.acc_profiles where id = auth.uid() and active);
$$;

create or replace function public.acc_is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.acc_profiles where id = auth.uid() and active and role='admin');
$$;
grant execute on function public.acc_is_active() to authenticated;
grant execute on function public.acc_is_admin() to authenticated;

drop policy if exists "acc profiles read" on public.acc_profiles;
create policy "acc profiles read" on public.acc_profiles for select to authenticated
  using (id = auth.uid() or public.acc_is_admin());

drop policy if exists "acc profiles admin insert" on public.acc_profiles;
create policy "acc profiles admin insert" on public.acc_profiles for insert to authenticated
  with check (public.acc_is_admin());

drop policy if exists "acc profiles admin update" on public.acc_profiles;
create policy "acc profiles admin update" on public.acc_profiles for update to authenticated
  using (public.acc_is_admin()) with check (public.acc_is_admin());

drop policy if exists "acc entries all" on public.acc_entries;
create policy "acc entries all" on public.acc_entries for all to authenticated
  using (public.acc_is_active()) with check (public.acc_is_active());

-- Admin resets another user's password (own password change uses Supabase Auth directly)
create or replace function public.acc_admin_set_password(target_username text, new_password text)
returns void language plpgsql security definer set search_path = public, auth, extensions as $$
declare target_id uuid;
begin
  if not public.acc_is_admin() then raise exception 'admin only'; end if;
  if length(new_password) < 6 then raise exception 'password too short'; end if;
  select id into target_id from public.acc_profiles where username = lower(target_username);
  if target_id is null then raise exception 'user not found'; end if;
  update auth.users
     set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf')),
         updated_at = now()
   where id = target_id;
end;
$$;
revoke all on function public.acc_admin_set_password(text,text) from public;
grant execute on function public.acc_admin_set_password(text,text) to authenticated;

-- AFTER creating the two Auth users in the dashboard
-- (haitham@retro.local and ehab@retro.local), run these two lines:
-- insert into public.acc_profiles (id, username, display_name, role)
--   select id,'haitham','هيثم','admin' from auth.users where email='haitham@retro.local'
--   on conflict (id) do update set role='admin', active=true;
-- insert into public.acc_profiles (id, username, display_name, role)
--   select id,'ehab','إيهاب','staff' from auth.users where email='ehab@retro.local'
--   on conflict (id) do update set active=true;

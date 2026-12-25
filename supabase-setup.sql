-- =====================================================================
-- KITCC Thalassemia Register - Supabase setup (users + super admin)
-- Supabase > SQL Editor mein poora paste karke Run karein.
-- Pehle neeche "STARTING PASSWORDS" wali lines mein passwords badal lein.
-- Dobara run karna safe hai (purana data delete nahi hota).
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- data table ----------
create table if not exists public.records (
  coll        text        not null,
  id          text        not null,
  data        jsonb       not null default '{}',
  deleted     boolean     not null default false,
  created_by  text,
  created_at  timestamptz not null default now(),
  updated_by  text,
  updated_at  timestamptz not null default now(),
  primary key (coll, id)
);
alter table public.records add column if not exists created_by text;
alter table public.records add column if not exists created_at timestamptz not null default now();
update public.records set created_by = updated_by where created_by is null;
create index if not exists records_updated_at_idx on public.records (updated_at);

create or replace function public.records_touch() returns trigger as $$
begin
  if tg_op = 'INSERT' then
    new.created_by := coalesce(new.created_by, new.updated_by);
    new.created_at := now();
  else
    new.created_by := old.created_by;
    new.created_at := old.created_at;
  end if;
  new.updated_at := now();
  return new;
end $$ language plpgsql;
drop trigger if exists records_touch on public.records;
create trigger records_touch before insert or update on public.records
  for each row execute function public.records_touch();

-- ---------- users (profiles) ----------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  login_id   text unique not null,
  name       text not null,
  role       text not null default 'user' check (role in ('admin','user')),
  active     boolean not null default true,
  created_at timestamptz not null default now()
);

create or replace function public.is_active() returns boolean
language sql security definer stable set search_path = public as
$$ select coalesce((select active from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_admin() returns boolean
language sql security definer stable set search_path = public as
$$ select coalesce((select active and role = 'admin' from public.profiles where id = auth.uid()), false) $$;

-- ---------- security (RLS) ----------
alter table public.records  enable row level security;
alter table public.profiles enable row level security;

drop policy if exists "staff full access" on public.records;
drop policy if exists "active staff access" on public.records;
create policy "active staff access" on public.records
  for all to authenticated using (public.is_active()) with check (public.is_active());

drop policy if exists "own or admin profile" on public.profiles;
create policy "own or admin profile" on public.profiles
  for select to authenticated using (id = auth.uid() or public.is_admin());
-- profiles mein direct insert/update/delete nahi: sirf neeche wale admin functions se.

-- ---------- internal: user banana ----------
create or replace function public._make_user(p_login text, p_name text, p_password text, p_role text)
returns uuid language plpgsql security definer set search_path = public, auth, extensions as $$
declare
  uid uuid := gen_random_uuid();
  lg  text := lower(trim(p_login));
  em  text := lower(trim(p_login)) || '@kitcc.example.com';
begin
  if lg !~ '^[a-z0-9._-]{3,30}$' then raise exception 'Login ID sirf 3-30 letters/digits/._- ho sakta hai'; end if;
  if length(coalesce(p_password,'')) < 6 then raise exception 'Password kam az kam 6 characters ka ho'; end if;
  if p_role not in ('admin','user') then raise exception 'Role galat hai'; end if;
  if exists (select 1 from public.profiles where login_id = lg) then
    raise exception 'Login ID "%" pehle se maujood hai', lg;
  end if;

  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
    confirmation_token, recovery_token, email_change_token_new, email_change)
  values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', em,
    crypt(p_password, gen_salt('bf')), now(),
    '{"provider":"email","providers":["email"]}', '{}', now(), now(), '', '', '', '');

  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), uid, uid::text,
    jsonb_build_object('sub', uid::text, 'email', em, 'email_verified', true),
    'email', now(), now(), now());

  insert into public.profiles (id, login_id, name, role, active) values (uid, lg, trim(p_name), p_role, true);
  return uid;
end $$;
revoke all on function public._make_user(text,text,text,text) from public, anon, authenticated;

-- ---------- admin functions (app ke Admin panel se chalte hain) ----------
create or replace function public.admin_create_user(p_login text, p_name text, p_password text, p_role text)
returns uuid language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Sirf Super Admin yeh kar sakta hai'; end if;
  return public._make_user(p_login, p_name, p_password, p_role);
end $$;

create or replace function public.admin_set_password(p_user uuid, p_password text)
returns void language plpgsql security definer set search_path = public, auth, extensions as $$
begin
  if not public.is_admin() then raise exception 'Sirf Super Admin yeh kar sakta hai'; end if;
  if length(coalesce(p_password,'')) < 6 then raise exception 'Password kam az kam 6 characters ka ho'; end if;
  update auth.users set encrypted_password = crypt(p_password, gen_salt('bf')), updated_at = now() where id = p_user;
end $$;

create or replace function public.admin_update_user(p_user uuid, p_role text, p_active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Sirf Super Admin yeh kar sakta hai'; end if;
  if p_user = auth.uid() then raise exception 'Apna role ya status yahan se nahi badal sakte'; end if;
  update public.profiles set role = coalesce(p_role, role), active = coalesce(p_active, active) where id = p_user;
end $$;

create or replace function public.admin_stats()
returns table (created_by text, coll text, total bigint, today bigint, last_at timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Sirf Super Admin yeh kar sakta hai'; end if;
  return query
    select r.created_by, r.coll,
           count(*) filter (where not r.deleted),
           count(*) filter (where not r.deleted
                 and (r.created_at at time zone 'Asia/Karachi')::date = (now() at time zone 'Asia/Karachi')::date),
           max(r.updated_at)
    from public.records r group by r.created_by, r.coll;
end $$;

grant execute on function public.admin_create_user(text,text,text,text) to authenticated;
grant execute on function public.admin_set_password(uuid,text)          to authenticated;
grant execute on function public.admin_update_user(uuid,text,boolean)   to authenticated;
grant execute on function public.admin_stats()                          to authenticated;
grant execute on function public.is_active(), public.is_admin()         to authenticated;

-- ---------- live updates ----------
do $$ begin
  alter publication supabase_realtime add table public.records;
exception when duplicate_object then null; end $$;

-- =====================================================================
-- STARTING PASSWORDS  (run karne se pehle badal lein; baad mein Admin panel se bhi badal sakte hain)
-- Login ID:  admin / user1 / user2 / user3
-- =====================================================================
do $$ begin
  if not exists (select 1 from public.profiles where login_id = 'admin') then
    perform public._make_user('admin', 'Super Admin', 'Admin@12345', 'admin');
  end if;
  if not exists (select 1 from public.profiles where login_id = 'user1') then
    perform public._make_user('user1', 'User 1', 'User1@12345', 'user');
  end if;
  if not exists (select 1 from public.profiles where login_id = 'user2') then
    perform public._make_user('user2', 'User 2', 'User2@12345', 'user');
  end if;
  if not exists (select 1 from public.profiles where login_id = 'user3') then
    perform public._make_user('user3', 'User 3', 'User3@12345', 'user');
  end if;
end $$;

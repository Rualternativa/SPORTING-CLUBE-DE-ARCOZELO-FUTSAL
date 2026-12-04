-- ============================================================
-- SIAP-GR · Esquema Supabase  (v2)
-- Executar em: SQL Editor → New query → colar → Run
-- Idempotente: pode voltar a executar sem perder dados.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- ------------------------- perfis -------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null default '',
  email text,
  role text not null default 'pending' check (role in ('super', 'admin', 'pending')),
  active boolean not null default true,
  created_at timestamptz not null default now(),
  last_seen timestamptz
);

-- migração para instalações anteriores
alter table public.profiles add column if not exists email text;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, name, email)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'name', ''),
    new.email
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

-- preencher perfis / emails de contas já existentes
insert into public.profiles (id, name, email)
select u.id, coalesce(u.raw_user_meta_data ->> 'name', ''), u.email
from auth.users u
on conflict (id) do nothing;

update public.profiles p
   set email = u.email
  from auth.users u
 where u.id = p.id and p.email is null;

-- --------------------- estado da aplicação ---------------------
create table if not exists public.club_state (
  id text primary key,
  data jsonb not null default '{}'::jsonb,
  rev bigint not null default 0,
  updated_at timestamptz not null default now(),
  updated_by uuid
);

insert into public.club_state (id, data)
values ('default', '{}'::jsonb)
on conflict (id) do nothing;

create or replace function public.state_touch()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  new.updated_at := now();
  new.updated_by := auth.uid();
  new.rev := coalesce(old.rev, 0) + 1;
  return new;
end;
$$;

drop trigger if exists club_state_touch on public.club_state;
create trigger club_state_touch
before update on public.club_state
for each row execute function public.state_touch();

-- ------------------- configuração de instalação -------------------
create table if not exists public.app_config (
  key text primary key,
  value text not null
);

alter table public.app_config enable row level security;
revoke all on public.app_config from anon, authenticated;

-- Código de instalação (uso único). Alterar implica gerar novo hash.
insert into public.app_config (key, value)
values ('bootstrap_hash', 'b3cf0db93a6af70fd9763897a297fe3aafa063fead07009395ea871ce9380516')
on conflict (key) do nothing;

-- ----------------------- funções auxiliares -----------------------
create or replace function public.my_role()
returns text
language sql stable security definer
set search_path = public
as $$
  select role from public.profiles where id = auth.uid()
$$;

create or replace function public.is_super()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and active and role = 'super'
  )
$$;

create or replace function public.is_staff()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and active and role in ('super', 'admin')
  )
$$;

-- --------------------------- RLS ---------------------------
alter table public.profiles enable row level security;
alter table public.club_state enable row level security;

drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles
  for select to authenticated
  using (id = auth.uid() or public.is_super());

drop policy if exists state_select on public.club_state;
create policy state_select on public.club_state
  for select to authenticated
  using (public.is_staff());

drop policy if exists state_insert on public.club_state;
create policy state_insert on public.club_state
  for insert to authenticated
  with check (public.is_staff());

drop policy if exists state_update on public.club_state;
create policy state_update on public.club_state
  for update to authenticated
  using (public.is_staff())
  with check (public.is_staff());

-- --------------------------- permissões ---------------------------
-- Sem estes GRANT, o PostgREST devolve 401/42501 mesmo com RLS correto.
grant select on public.profiles to authenticated;
grant select, insert, update on public.club_state to authenticated;

-- escritas em profiles apenas através das funções abaixo
revoke insert, update, delete on public.profiles from anon, authenticated;

-- --------------------- RPC: primeiro acesso ---------------------
create or replace function public.bootstrap_super(p_name text, p_code text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if auth.uid() is null then
    raise exception 'Sessão inválida';
  end if;

  if exists (select 1 from public.profiles where role = 'super' and active) then
    raise exception 'Já existe um super-admin';
  end if;

  if not exists (
    select 1 from public.app_config
    where key = 'bootstrap_hash'
      and value = encode(digest(p_code, 'sha256'), 'hex')
  ) then
    raise exception 'Código de instalação inválido';
  end if;

  update public.profiles
     set role = 'super',
         active = true,
         name = coalesce(nullif(p_name, ''), name)
   where id = auth.uid();

  delete from public.app_config where key = 'bootstrap_hash';
end;
$$;

-- ----------------- RPC: gestão de utilizadores -----------------
create or replace function public.admin_set_user(
  p_id uuid,
  p_role text,
  p_name text default null,
  p_active boolean default null
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_current text;
  v_supers integer;
begin
  if not public.is_super() then
    raise exception 'Sem permissão';
  end if;

  if p_role not in ('super', 'admin', 'pending') then
    raise exception 'Perfil inválido';
  end if;

  select role into v_current from public.profiles where id = p_id;
  if v_current is null then
    raise exception 'Utilizador não encontrado';
  end if;

  select count(*) into v_supers
  from public.profiles where role = 'super' and active;

  if v_current = 'super' and v_supers <= 1 and (p_role <> 'super' or p_active = false) then
    raise exception 'Tem de existir pelo menos um super-admin ativo';
  end if;

  update public.profiles
     set role = p_role,
         name = coalesce(p_name, name),
         active = coalesce(p_active, active)
   where id = p_id;
end;
$$;

-- --------------------- RPC: último acesso ---------------------
create or replace function public.touch_me()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles set last_seen = now() where id = auth.uid();
end;
$$;

-- -------------------------- permissões --------------------------
revoke all on function public.bootstrap_super(text, text) from public;
revoke all on function public.admin_set_user(uuid, text, text, boolean) from public;
revoke all on function public.touch_me() from public;

grant execute on function public.bootstrap_super(text, text) to authenticated;
grant execute on function public.admin_set_user(uuid, text, text, boolean) to authenticated;
grant execute on function public.touch_me() to authenticated;
grant execute on function public.my_role() to authenticated;
grant execute on function public.is_super() to authenticated;
grant execute on function public.is_staff() to authenticated;

-- --------------------------- realtime ---------------------------
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin
      alter publication supabase_realtime add table public.club_state;
    exception when duplicate_object then null;
    end;
  end if;
end
$$;

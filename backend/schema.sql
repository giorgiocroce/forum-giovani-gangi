-- MadonieLink v2: dati condivisi + regole di sicurezza per uso pubblico.
-- Incolla TUTTO nell'SQL Editor di Supabase e premi Run. Si può rieseguire senza danni.

-- ===== tabelle =====
create table if not exists public.items (
  coll text not null, id text not null, data jsonb,
  ord double precision not null default 0,
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  primary key (coll, id)
);
alter table public.items add column if not exists owner uuid;
create table if not exists public.usernames (username text primary key, uid uuid not null unique references auth.users(id) on delete cascade);
create table if not exists public.admins (uid uuid primary key references auth.users(id) on delete cascade);
create table if not exists public.invites (code text primary key, max_uses int not null default 1000, uses int not null default 0, active boolean not null default true);
insert into public.invites(code) values ('MADONIE2026') on conflict do nothing;

-- ===== funzioni di supporto =====
create or replace function public.my_username() returns text language sql stable security definer set search_path=public as
$$ select username from public.usernames where uid = auth.uid() $$;
create or replace function public.is_admin() returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from public.admins where uid = auth.uid()) $$;
create or replace function public.check_invite(code text) returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from public.invites i where upper(i.code)=upper(trim(check_invite.code)) and i.active and i.uses < i.max_uses) $$;
grant execute on function public.check_invite(text) to anon, authenticated;

-- ===== iscrizione: codice d'invito obbligatorio e nome utente unico =====
create or replace function public.on_signup() returns trigger language plpgsql security definer set search_path=public as $$
declare u text := lower(coalesce(new.raw_user_meta_data->>'username',''));
        c text := upper(trim(coalesce(new.raw_user_meta_data->>'invite','')));
begin
  if u !~ '^[a-z0-9._]{3,20}$' then raise exception 'ML_BAD_USERNAME'; end if;
  if exists(select 1 from public.usernames where username=u) then raise exception 'ML_USERNAME_TAKEN'; end if;
  update public.invites set uses = uses + 1 where upper(code)=c and active and uses < max_uses;
  if not found then raise exception 'ML_BAD_INVITE'; end if;
  return new;
end $$;
create or replace function public.after_signup() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.usernames(username, uid) values (lower(new.raw_user_meta_data->>'username'), new.id);
  if not exists(select 1 from public.admins) then insert into public.admins(uid) values (new.id); end if;
  return new;
end $$;
drop trigger if exists ml_on_signup on auth.users;
drop trigger if exists ml_after_signup on auth.users;
create trigger ml_on_signup before insert on auth.users for each row execute function public.on_signup();
create trigger ml_after_signup after insert on auth.users for each row execute function public.after_signup();

-- ===== chi può fare cosa sui contenuti =====
create or replace function public.ml_identity(coll text, id text, d jsonb) returns text language sql immutable as $$
  select case coll
    when 'users' then id when 'wallet' then id when 'saved' then id
    when 'posts' then d->>'author' when 'jobs' then d->>'author' when 'matches' then d->>'author'
    when 'acts' then d->>'from' when 'msgs' then d->>'from' when 'chats' then d->>'owner'
    when 'apps' then d->>'u' when 'seeks' then d->>'u' when 'rides' then d->>'u'
    when 'notices' then d->>'u' when 'moments' then d->>'u' when 'orders' then d->>'u'
    else null end $$;

create or replace function public.ml_minus(a jsonb, b jsonb) returns setof jsonb language sql immutable as $$
  select x from jsonb_array_elements(case when jsonb_typeof(a)='array' then a else '[]'::jsonb end) x
  where not exists (select 1 from jsonb_array_elements(case when jsonb_typeof(b)='array' then b else '[]'::jsonb end) y where y = x) $$;

create or replace function public.items_guard() returns trigger language plpgsql security definer set search_path=public as $$
declare me text := public.my_username(); adm boolean := public.is_admin(); k text; allowed text[]; promo boolean;
begin
  if auth.uid() is null then raise exception 'ML_NOT_LOGGED'; end if;
  if pg_column_size(new.data) > 1500000 then raise exception 'ML_TOO_BIG'; end if;
  new.updated_at := now(); new.updated_by := auth.uid();
  if tg_op = 'INSERT' then
    new.owner := auth.uid();
    -- upsert su un elemento esistente: i controlli li fa il ramo UPDATE
    if exists(select 1 from public.items where coll=new.coll and id=new.id) then return new; end if;
    if adm then return new; end if;
    if me is null or public.ml_identity(new.coll,new.id,new.data) is distinct from me then raise exception 'ML_NOT_YOURS'; end if;
    return new;
  end if;
  new.owner := old.owner;
  if adm then return new; end if;
  if new.coll = 'users' and new.id = me then new.owner := auth.uid(); return new; end if;
  if old.owner = auth.uid() then
    if public.ml_identity(new.coll,new.id,new.data) is distinct from me then raise exception 'ML_NOT_YOURS'; end if;
    return new;
  end if;
  allowed := case new.coll
    when 'posts' then array['likes','votes','going','comments','promoted','date','time']
    when 'matches' then array['players'] when 'rides' then array['riders']
    when 'moments' then array['likes','comments'] when 'places' then array['reviews']
    else array[]::text[] end;
  promo := new.coll='posts' and coalesce((old.data->>'promoted')::boolean,false)=false and coalesce((new.data->>'promoted')::boolean,false)=true;
  for k in select key from jsonb_each(new.data) union select key from jsonb_each(old.data) loop
    continue when (new.data->k) is not distinct from (old.data->k);
    if not (k = any(allowed)) then raise exception 'ML_NOT_YOURS'; end if;
    if k in ('promoted','date','time') then
      if not promo then raise exception 'ML_NOT_YOURS'; end if;
    elsif k in ('comments','reviews') then
      if exists(select 1 from public.ml_minus(new.data->k, old.data->k) x where x->>'u' is distinct from me)
      or exists(select 1 from public.ml_minus(old.data->k, new.data->k) x where x->>'u' is distinct from me) then raise exception 'ML_NOT_YOURS'; end if;
    elsif k = 'going' and promo then
      if exists(select 1 from public.ml_minus(old.data->k, new.data->k)) then raise exception 'ML_NOT_YOURS'; end if;
    else
      if exists(select 1 from public.ml_minus(new.data->k, old.data->k) x where x <> to_jsonb(me))
      or exists(select 1 from public.ml_minus(old.data->k, new.data->k) x where x <> to_jsonb(me)) then raise exception 'ML_NOT_YOURS'; end if;
    end if;
  end loop;
  return new;
end $$;
drop trigger if exists items_touch on public.items;
drop trigger if exists items_guard on public.items;
create trigger items_guard before insert or update on public.items for each row execute function public.items_guard();

-- ===== permessi (Row Level Security) =====
alter table public.items enable row level security;
alter table public.usernames enable row level security;
alter table public.admins enable row level security;
alter table public.invites enable row level security;
drop policy if exists "leggono gli iscritti" on public.items;
drop policy if exists "scrivono gli iscritti" on public.items;
drop policy if exists "items_select" on public.items;
drop policy if exists "items_insert" on public.items;
drop policy if exists "items_update" on public.items;
drop policy if exists "items_delete" on public.items;
create policy "items_select" on public.items for select to authenticated using (true);
create policy "items_insert" on public.items for insert to authenticated with check (true);
create policy "items_update" on public.items for update to authenticated using (true) with check (true);
create policy "items_delete" on public.items for delete to authenticated using (owner = auth.uid() or public.is_admin());
drop policy if exists "usernames_select" on public.usernames;
create policy "usernames_select" on public.usernames for select to anon, authenticated using (true);
drop policy if exists "admins_select" on public.admins;
create policy "admins_select" on public.admins for select to authenticated using (true);

-- ===== tempo reale =====
do $$ begin alter publication supabase_realtime add table public.items;
exception when duplicate_object then null; end $$;

-- Legendary Planner: the database itself checks the password. Nothing in kv can be read or written without a valid key,
-- and a key is only given for the admin password, the training password or a manager's PIN.
create extension if not exists pgcrypto with schema extensions;

create table public.leg_secret (id int primary key default 1 check (id = 1), admin_hash text not null, ops_hash text not null, rec_hash text, changed_at timestamptz not null default now());
create table public.leg_pin (name text primary key, pin_hash text not null);
create table public.leg_session (key_hash text primary key, role text not null check (role in ('director','ops','mgr')), name text, expires timestamptz not null);
create table public.leg_fail (at timestamptz not null default now(), ip text, who text);
create index leg_fail_at on public.leg_fail (at);
alter table public.leg_secret enable row level security;
alter table public.leg_pin enable row level security;
alter table public.leg_session enable row level security;
alter table public.leg_fail enable row level security;
revoke all on public.leg_secret, public.leg_pin, public.leg_session, public.leg_fail from public, anon, authenticated;

-- Passwords already in use carry on working: their stored form moves out of kv, locked away and hashed again.
insert into public.leg_secret (id, admin_hash, ops_hash, rec_hash)
  select 1, extensions.crypt(value->>'pinHash', extensions.gen_salt('bf', 8)), extensions.crypt(value->>'opsHash', extensions.gen_salt('bf', 8)),
         case when value->>'recHash' is not null then extensions.crypt(value->>'recHash', extensions.gen_salt('bf', 8)) end
  from public.kv where key = 'config' and value->>'pinHash' is not null and value->>'opsHash' is not null;
insert into public.leg_pin (name, pin_hash)
  select e.key, extensions.crypt(e.value->>'pinHash', extensions.gen_salt('bf', 8)) from public.kv, jsonb_each(value->'byName') e where kv.key = 'bpeople' and e.value->>'pinHash' is not null;

-- the form a typed password takes before it is hashed (same as the page has always used)
create function public.leg_h(p text) returns text language sql immutable set search_path = '' as $$ select encode(sha256(convert_to('salgado-planner:' || coalesce(p, ''), 'UTF8')), 'hex') $$;

create function public.leg_who(out role text, out name text) language sql stable security definer set search_path = '' as $$
  select s.role, s.name from public.leg_session s
  where s.key_hash = encode(sha256(convert_to(nullif(current_setting('request.headers', true), '')::json ->> 'x-leg-key', 'UTF8')), 'hex') and s.expires > now() $$;
create function public.leg_can() returns boolean language sql stable security definer set search_path = '' as $$ select coalesce((select role from public.leg_who()) in ('director', 'ops'), false) $$;

-- wrong guesses: 10 per address, 10 per manager name and 200 in all, every 15 minutes
create function public.leg_blocked(p_who text) returns boolean language plpgsql security definer set search_path = '' as $$
declare h json := nullif(current_setting('request.headers', true), '')::json; v_ip text := coalesce(h->>'cf-connecting-ip', h->>'x-forwarded-for', '?'); begin
  perform pg_advisory_xact_lock(710271);
  delete from public.leg_fail where at < now() - interval '1 hour';
  delete from public.leg_session where expires < now();
  return (select count(*) filter (where ip = v_ip) >= 10 or count(*) >= 200 or count(*) filter (where who = p_who and p_who like 'mgr:%') >= 10 from public.leg_fail where at > now() - interval '15 minutes');
end $$;
create function public.leg_wrong(p_who text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare h json := nullif(current_setting('request.headers', true), '')::json; begin
  insert into public.leg_fail (ip, who) values (coalesce(h->>'cf-connecting-ip', h->>'x-forwarded-for', '?'), left(p_who, 80)); return '{"ok": false}'::jsonb; end $$;
create function public.leg_key(p_role text, p_name text, p_for interval) returns text language plpgsql security definer set search_path = '' as $$
declare k text := encode(extensions.gen_random_bytes(32), 'hex'); begin
  insert into public.leg_session values (encode(sha256(convert_to(k, 'UTF8')), 'hex'), p_role, p_name, now() + p_for); return k; end $$;

-- What the start page may know: is it set up, and is this key still good
create function public.leg_state() returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('setup', exists (select 1 from public.leg_secret), 'role', w.role, 'name', w.name,
    'rec', case when w.role in ('director', 'ops') then (select rec_hash is not null from public.leg_secret) end,
    'pins', case when w.role in ('director', 'ops') then (select coalesce(jsonb_agg(p.name), '[]') from public.leg_pin p) end)
  from (select 1) x left join public.leg_who() w on true $$;

create function public.leg_login(p_pw text, p_unlock boolean default false) returns jsonb language plpgsql security definer set search_path = '' as $$
declare s public.leg_secret; r text; begin
  if public.leg_blocked('pw') then return '{"ok": false, "wait": true}'; end if;
  select * into s from public.leg_secret; if not found then return '{"ok": false}'; end if;
  if extensions.crypt(public.leg_h(p_pw), s.admin_hash) = s.admin_hash then r := 'director'; elsif extensions.crypt(public.leg_h(p_pw), s.ops_hash) = s.ops_hash then r := 'ops'; else return public.leg_wrong('pw'); end if;
  return jsonb_build_object('ok', true, 'role', r, 'key', public.leg_key(r, null, case when p_unlock then interval '20 minutes' else interval '7 days' end)); end $$;
create function public.leg_mgr_login(p_name text, p_pin text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare p public.leg_pin; begin
  if public.leg_blocked('mgr:' || lower(trim(p_name))) then return '{"ok": false, "wait": true}'; end if;
  select * into p from public.leg_pin where lower(name) = lower(trim(p_name)) limit 1;
  if not found or extensions.crypt(public.leg_h('mgr:' || p.name || ':' || trim(p_pin)), p.pin_hash) <> p.pin_hash then return public.leg_wrong('mgr:' || lower(trim(p_name))); end if;
  return jsonb_build_object('ok', true, 'role', 'mgr', 'name', p.name, 'key', public.leg_key('mgr', p.name, interval '7 days')); end $$;
create function public.leg_logout() returns void language sql security definer set search_path = '' as $$
  delete from public.leg_session where key_hash = encode(sha256(convert_to(nullif(current_setting('request.headers', true), '')::json ->> 'x-leg-key', 'UTF8')), 'hex') $$;
create function public.leg_lower() returns void language sql security definer set search_path = '' as $$
  update public.leg_session set role = 'ops' where role = 'director' and key_hash = encode(sha256(convert_to(nullif(current_setting('request.headers', true), '')::json ->> 'x-leg-key', 'UTF8')), 'hex') $$;

create function public.leg_first(p_admin text, p_ops text) returns jsonb language plpgsql security definer set search_path = '' as $$ begin
  perform pg_advisory_xact_lock(710271);
  if exists (select 1 from public.leg_secret) or exists (select 1 from public.kv) then return '{"ok": false, "set": true}'; end if;
  if length(p_admin) < 6 or length(p_ops) < 6 or p_admin = p_ops then return '{"ok": false}'; end if;
  insert into public.leg_secret values (1, extensions.crypt(public.leg_h(p_admin), extensions.gen_salt('bf', 8)), extensions.crypt(public.leg_h(p_ops), extensions.gen_salt('bf', 8)), null, now());
  return jsonb_build_object('ok', true, 'role', 'director', 'key', public.leg_key('director', null, interval '7 days')); end $$;

-- Changing a password needs the current admin password; everyone signed in with the old one is signed out.
create function public.leg_set_pw(p_which text, p_new text, p_admin text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare s public.leg_secret; me text := encode(sha256(convert_to(coalesce(nullif(current_setting('request.headers', true), '')::json ->> 'x-leg-key', ''), 'UTF8')), 'hex'); n text := public.leg_h(p_new); begin
  if (select role from public.leg_who()) is distinct from 'director' then return '{"ok": false, "why": "role"}'; end if;
  if public.leg_blocked('pw') then return '{"ok": false, "why": "wait"}'; end if;
  select * into s from public.leg_secret where id = 1;
  if p_which = 'admin' and extensions.crypt(public.leg_h(p_admin), s.admin_hash) <> s.admin_hash then perform public.leg_wrong('pw'); return '{"ok": false, "why": "old"}'; end if;
  if coalesce(length(p_new), 0) < 6 then return '{"ok": false, "why": "short"}'; end if;
  if p_which = 'admin' then
    if extensions.crypt(n, s.ops_hash) = s.ops_hash then return '{"ok": false, "why": "same"}'; end if;
    update public.leg_secret set admin_hash = extensions.crypt(n, extensions.gen_salt('bf', 8)), changed_at = now() where id = 1; delete from public.leg_session where role = 'director' and key_hash <> me;
  elsif p_which = 'ops' then
    if extensions.crypt(n, s.admin_hash) = s.admin_hash then return '{"ok": false, "why": "same"}'; end if;
    update public.leg_secret set ops_hash = extensions.crypt(n, extensions.gen_salt('bf', 8)), changed_at = now() where id = 1; delete from public.leg_session where role = 'ops' and key_hash <> me;
  else return '{"ok": false}'; end if;
  return '{"ok": true}'; end $$;
create function public.leg_set_rec(p_code text) returns boolean language plpgsql security definer set search_path = '' as $$ begin
  if (select role from public.leg_who()) is distinct from 'director' or coalesce(length(p_code), 0) < 16 then return false; end if;
  update public.leg_secret set rec_hash = extensions.crypt(public.leg_h('rec:' || p_code), extensions.gen_salt('bf', 8)) where id = 1; return true; end $$;
create function public.leg_recover(p_code text, p_admin text, p_ops text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare s public.leg_secret; begin
  if public.leg_blocked('rec') then return '{"ok": false, "wait": true}'; end if;
  select * into s from public.leg_secret where id = 1;
  if s.rec_hash is null then return '{"ok": false, "none": true}'; end if;
  if extensions.crypt(public.leg_h('rec:' || p_code), s.rec_hash) <> s.rec_hash then return public.leg_wrong('rec'); end if;
  if length(p_admin) < 6 or length(p_ops) < 6 or p_admin = p_ops then return '{"ok": false, "short": true}'; end if;
  update public.leg_secret set admin_hash = extensions.crypt(public.leg_h(p_admin), extensions.gen_salt('bf', 8)), ops_hash = extensions.crypt(public.leg_h(p_ops), extensions.gen_salt('bf', 8)), changed_at = now() where id = 1;
  delete from public.leg_session where role in ('director', 'ops');
  return jsonb_build_object('ok', true, 'role', 'director', 'key', public.leg_key('director', null, interval '7 days')); end $$;
create function public.leg_set_pin(p_name text, p_pin text) returns boolean language plpgsql security definer set search_path = '' as $$ begin
  if (select role from public.leg_who()) is distinct from 'director' or p_pin !~ '^\d{4,8}$' or coalesce(trim(p_name), '') = '' then return false; end if;
  insert into public.leg_pin values (p_name, extensions.crypt(public.leg_h('mgr:' || p_name || ':' || p_pin), extensions.gen_salt('bf', 8))) on conflict (name) do update set pin_hash = excluded.pin_hash;
  delete from public.leg_session where role = 'mgr' and name = p_name; return true; end $$;

-- A manager gets only his own page and his own tasks
create function public.leg_mgr_data() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare w record; me jsonb; pub jsonb; sc text; o jsonb; begin
  select * into w from public.leg_who(); if w.role is distinct from 'mgr' then return null; end if;
  select value->'byName'->w.name into me from public.kv where key = 'bpeople'; if me is null or coalesce(me->>'kind', '') = '' then return null; end if;
  sc := case when me->>'kind' = 'bm' then 'u:' || (me->>'unit_id') else 'r:' || (me->>'region_id') end;
  select value into pub from public.kv where key = 'mgrpub';
  o := jsonb_build_object('config', '{"units": [], "regions": []}'::jsonb, 'bpeople', jsonb_build_object('byName', jsonb_build_object(w.name, me - 'pinHash')),
    'mgrpub', jsonb_build_object('at', pub->'at', 'by', pub->'by', 'pages', case when pub->'pages' ? sc then jsonb_build_object(sc, pub->'pages'->sc) else '{}'::jsonb end));
  return o || coalesce((select jsonb_object_agg(k.key, jsonb_build_object('title', k.value->'title', 'status', k.value->'status', 'items', (select jsonb_agg(i) from jsonb_array_elements(k.value->'items') i where i->>'owner' = w.name)))
    from public.kv k where k.key like 'task:%' and jsonb_typeof(k.value->'items') = 'array' and exists (select 1 from jsonb_array_elements(k.value->'items') i where i->>'owner' = w.name)), '{}'::jsonb); end $$;
create function public.leg_mgr_tick(p_key text, p_item text, p_on boolean, p_note text default '') returns boolean language plpgsql security definer set search_path = '' as $$
declare w record; n int; begin
  select * into w from public.leg_who(); if w.role is distinct from 'mgr' or p_key not like 'task:%' then return false; end if;
  update public.kv set updated_at = now(), updated_by = left(w.name, 80), value = jsonb_set(value, '{items}', (select jsonb_agg(case when i->>'id' = p_item and i->>'owner' = w.name and not coalesce((i->>'done')::boolean, false)
      then case when p_on then (i - 'back') || jsonb_build_object('reported', jsonb_build_object('at', to_char(now() at time zone 'Asia/Colombo', 'YYYY-MM-DD'), 'note', left(coalesce(p_note, ''), 500), 'by', w.name)) else i - 'reported' end else i end order by ord)
      from jsonb_array_elements(value->'items') with ordinality t(i, ord)))
    where key = p_key and jsonb_typeof(value->'items') = 'array' and exists (select 1 from jsonb_array_elements(value->'items') i where i->>'id' = p_item and i->>'owner' = w.name and not coalesce((i->>'done')::boolean, false));
  get diagnostics n = row_count; return n = 1; end $$;

-- Password hashes never go back into kv (an old backup could bring them in)
create function public.leg_strip() returns trigger language plpgsql set search_path = '' as $$ begin
  if new.key = 'config' and jsonb_typeof(new.value) = 'object' then new.value := new.value - 'pinHash' - 'opsHash' - 'recHash'; end if;
  if new.key = 'bpeople' and jsonb_typeof(new.value->'byName') = 'object' then new.value := jsonb_set(new.value, '{byName}', coalesce((select jsonb_object_agg(e.key, case when jsonb_typeof(e.value) = 'object' then e.value - 'pinHash' else e.value end) from jsonb_each(new.value->'byName') e), '{}')); end if;
  return new; end $$;
create trigger leg_strip before insert or update on public.kv for each row execute function public.leg_strip();
update public.kv set value = value where key in ('config', 'bpeople');

-- kv: only with a key
drop policy if exists kv_read on public.kv; drop policy if exists kv_insert on public.kv; drop policy if exists kv_update on public.kv; drop policy if exists kv_delete on public.kv;
create policy kv_read on public.kv for select to anon, authenticated using ((select public.leg_can()));
create policy kv_insert on public.kv for insert to anon, authenticated with check ((select public.leg_can()));
create policy kv_update on public.kv for update to anon, authenticated using ((select public.leg_can())) with check ((select public.leg_can()));
revoke all on public.kv from public, anon, authenticated; grant select, insert, update on public.kv to anon, authenticated;

revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.leg_can(), public.leg_state(), public.leg_login(text, boolean), public.leg_mgr_login(text, text), public.leg_logout(), public.leg_lower(), public.leg_first(text, text), public.leg_set_pw(text, text, text),
  public.leg_set_rec(text), public.leg_recover(text, text, text), public.leg_set_pin(text, text), public.leg_mgr_data(), public.leg_mgr_tick(text, text, boolean, text) to anon, authenticated;
alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;
notify pgrst, 'reload schema';

-- FACETBREAK 랭킹 서버. Supabase > SQL Editor 에 전체를 붙여넣고 Run.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.fb_players(
  name text primary key, pass text not null, token uuid not null default gen_random_uuid(),
  banned boolean not null default false, until timestamptz, warn text, warns int not null default 0);
create table if not exists public.fb_scores(
  name text references public.fb_players(name) on delete cascade, kind text, val int not null, at timestamptz not null default now(),
  primary key(name,kind));
-- 테이블은 직접 접근 불가, 아래 함수로만 사용
alter table public.fb_players enable row level security;
alter table public.fb_scores enable row level security;
revoke all on public.fb_players, public.fb_scores from anon, authenticated;

create or replace function public.fb_join(n text, pw text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare p fb_players;
begin
  if n is null or n !~ '^[가-힣A-Za-z0-9_]{2,12}$' or length(coalesce(pw,'')) < 4 then return json_build_object('error','이름이나 비밀번호 형식이 달라요'); end if;
  insert into fb_players(name,pass) values(n, crypt(pw, gen_salt('bf'))) on conflict (name) do nothing;
  select * into p from fb_players where name = n;
  if p.pass <> crypt(pw, p.pass) then return json_build_object('error','이미 있는 이름이거나 비밀번호가 달라요'); end if;
  return json_build_object('token', p.token);
end $$;

create or replace function public.fb_me(n text, tok uuid) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare p fb_players;
begin
  select * into p from fb_players where name = n and token = tok;
  if not found then return json_build_object('gone', true); end if;
  return json_build_object('banned', p.banned, 'until', case when p.until > now() then p.until end, 'warn', p.warn, 'warns', p.warns);
end $$;

create or replace function public.fb_ack(n text, tok uuid) returns void
language sql security definer set search_path = public as $$
  update fb_players set warn = null where name = n and token = tok $$;

create or replace function public.fb_submit(n text, tok uuid, k text, v int) returns json
language plpgsql security definer set search_path = public as $$
declare p fb_players;
begin
  select * into p from fb_players where name = n and token = tok;
  if not found or p.banned or coalesce(p.until > now(), false) then return json_build_object('ok', false); end if;
  if k not in ('wave','rush') or v is null or v < 1 or v > 500 then return json_build_object('ok', false); end if;
  insert into fb_scores as s(name,kind,val) values(n,k,v)
  on conflict (name,kind) do update set val = excluded.val, at = now()
  where excluded.val > s.val or (k = 'rush' and s.at < date_trunc('minute', now()));
  return json_build_object('ok', true);
end $$;

create or replace function public.fb_board(k text) returns json
language sql security definer set search_path = public as $$
  select json_build_object(
    'left', 60 - floor(extract(second from now()))::int,
    'rows', coalesce((select json_agg(json_build_object('name', t.name, 'val', t.val)) from (
      select s.name, s.val from fb_scores s join fb_players p using(name)
      where s.kind = k and not p.banned and not coalesce(p.until > now(), false)
        and (k <> 'rush' or s.at >= date_trunc('minute', now()))
      order by s.val desc, s.at limit 30) t), '[]'::json)) $$;

-- 관리자 (개발자 코드 필요)
create or replace function public.fb_admin(code text, act text, target text default null, arg text default null) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  if encode(digest(regexp_replace(upper(coalesce(code,'')), '[^A-Z0-9]', '', 'g'), 'sha256'), 'hex')
     <> 'b2b97d1d9493b23ee372994715a9d9f115100e6b087e217f217fcef5c0790d6b' then
    perform pg_sleep(1); return json_build_object('error','권한이 없어요'); end if;
  if act = 'warn' then update fb_players set warn = left(coalesce(nullif(arg,''),'규칙을 지켜 주세요'),100), warns = warns + 1 where name = target;
  elsif act = 'suspend' then update fb_players set until = now() + make_interval(days => greatest(1, least(365, coalesce(arg::int, 1)))) where name = target;
  elsif act = 'ban' then update fb_players set banned = true where name = target;
  elsif act = 'unban' then update fb_players set banned = false, until = null where name = target;
  elsif act = 'delete' then delete from fb_players where name = target;
  end if;
  return json_build_object('players', coalesce((select json_agg(json_build_object('name', name, 'banned', banned,
    'until', case when until > now() then until end, 'warns', warns) order by name) from fb_players), '[]'::json));
end $$;

grant execute on function public.fb_join, public.fb_me, public.fb_ack, public.fb_submit, public.fb_board, public.fb_admin to anon, authenticated;

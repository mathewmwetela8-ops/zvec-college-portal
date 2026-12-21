-- ZVEC College Portal: database for student login, admin login, applications and visitor stats.
-- Paste this whole file into Supabase > SQL Editor > New query, then press Run. Safe to run again.
--
-- How access works: the website only ever calls the functions below. Every table has Row Level
-- Security switched on with no policies, so nobody can read or change a table directly.

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------- tables
create table if not exists public.students (
  id          bigserial primary key,
  year        int  not null default 2027,
  seq         int  not null,
  student_no  text generated always as (lpad(seq::text, 2, '0') || '/' || year::text) stored unique,
  full_name   text not null,
  phone       text,
  nrc         text,
  email       text,
  dob         date,
  sex         text,
  address     text,
  kin_name    text,
  kin_phone   text,
  notes       text,
  created_at  timestamptz not null default now(),
  unique (year, seq)
);

create table if not exists public.enrolments (
  id          bigserial primary key,
  student_id  bigint not null references public.students on delete cascade,
  course_id   text not null,             -- FP, BK, PS, ED, PCS, CE (course details live on the website)
  intake      date not null,             -- start date
  created_at  timestamptz not null default now(),
  unique (student_id, course_id, intake)
);

create table if not exists public.applications (
  id          bigserial primary key,
  ref         text not null unique,
  full_name   text not null,
  phone       text,
  nrc         text,
  course_id   text,
  intake      date,
  data        jsonb not null,
  status      text not null default 'pending' check (status in ('pending','admitted','declined')),
  student_id  bigint references public.students on delete set null,
  created_at  timestamptz not null default now()
);

create table if not exists public.visits (
  id          bigserial primary key,
  at          timestamptz not null default now(),
  page        text,
  visitor     text,                      -- random id kept in the visitor's browser
  referrer    text,
  device      text
);
create index if not exists visits_at on public.visits (at);

create table if not exists public.admin_settings (
  id          int primary key default 1 check (id = 1),
  pass_hash   text not null,
  updated_at  timestamptz not null default now()
);

create table if not exists public.admin_sessions (
  token       text primary key,
  expires_at  timestamptz not null
);

create table if not exists public.login_attempts (
  key         text not null,
  at          timestamptz not null default now()
);
create index if not exists login_attempts_key on public.login_attempts (key, at);

alter table public.students       enable row level security;
alter table public.enrolments     enable row level security;
alter table public.applications   enable row level security;
alter table public.visits         enable row level security;
alter table public.admin_settings enable row level security;
alter table public.admin_sessions enable row level security;
alter table public.login_attempts enable row level security;
revoke all on public.students, public.enrolments, public.applications, public.visits,
              public.admin_settings, public.admin_sessions, public.login_attempts from anon, authenticated;

-- ---------------------------------------------------------------- helpers
create or replace function public._norm(t text) returns text language sql immutable as
$$ select lower(regexp_replace(trim(coalesce(t,'')), '\s+', ' ', 'g')) $$;

-- "1/2027", "01 / 2027", "01-2027" -> "01/2027"
create or replace function public._norm_no(t text) returns text language sql immutable as
$$ select case when trim(coalesce(t,'')) ~ '^\d{1,4}\s*[/\-\s]?\s*20\d\d$'
   then lpad(((regexp_match(trim(t), '^(\d{1,4})'))[1])::int::text, 2, '0') || '/' || (regexp_match(trim(t), '(20\d\d)$'))[1]
   else trim(coalesce(t,'')) end $$;

create or replace function public._too_many(p_key text, p_max int) returns boolean
language sql security definer set search_path = public as
$$ select count(*) >= p_max from login_attempts where key = p_key and at > now() - interval '15 minutes' $$;

create or replace function public._admin(p_token text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from admin_sessions where token = p_token and expires_at > now()) then
    raise exception 'Your admin session has ended. Please sign in again.' using errcode = 'P0001';
  end if;
end $$;

create or replace function public._student_json(p_id bigint) returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'student_no', s.student_no, 'full_name', s.full_name, 'phone', s.phone, 'nrc', s.nrc,
    'email', s.email, 'created_at', s.created_at,
    'enrolments', coalesce((select jsonb_agg(jsonb_build_object('id', e.id, 'course_id', e.course_id, 'intake', e.intake) order by e.intake)
                            from enrolments e where e.student_id = s.id), '[]'::jsonb))
  from students s where s.id = p_id $$;

create or replace function public._new_student(p jsonb) returns bigint
language plpgsql security definer set search_path = public as $$
declare y int := coalesce(nullif(p->>'year','')::int, extract(year from nullif(p->>'intake','')::date)::int, 2027); n int; sid bigint;
begin
  if coalesce(trim(p->>'full_name'),'') = '' then raise exception 'Please enter the student''s full name.' using errcode='P0001'; end if;
  perform pg_advisory_xact_lock(424242, y);
  select coalesce(max(seq), 0) + 1 into n from students where year = y;
  insert into students (year, seq, full_name, phone, nrc, email, dob, sex, address, kin_name, kin_phone, notes)
  values (y, n, regexp_replace(trim(p->>'full_name'), '\s+', ' ', 'g'), nullif(trim(p->>'phone'),''), nullif(trim(p->>'nrc'),''),
          nullif(trim(p->>'email'),''), nullif(p->>'dob','')::date, nullif(p->>'sex',''), nullif(trim(p->>'address'),''),
          nullif(trim(p->>'kin_name'),''), nullif(trim(p->>'kin_phone'),''), nullif(trim(p->>'notes'),''))
  returning id into sid;
  return sid;
end $$;

-- ---------------------------------------------------------------- public (website visitors)
create or replace function public.log_visit(p_page text, p_visitor text, p_referrer text, p_device text) returns void
language sql security definer set search_path = public as $$
  insert into visits (page, visitor, referrer, device)
  values (left(p_page, 60), left(p_visitor, 40), left(p_referrer, 200), left(p_device, 20)) $$;

create or replace function public.submit_application(p jsonb) returns text
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  if length(p::text) > 10000 or coalesce(trim(p->>'full_name'),'') = '' then
    raise exception 'Please fill in your full name.' using errcode='P0001';
  end if;
  if public._too_many('app:' || coalesce(p->>'phone',''), 5) then
    raise exception 'Too many applications from this phone number. Please call 0979 665 300.' using errcode='P0001';
  end if;
  insert into login_attempts (key) values ('app:' || coalesce(p->>'phone',''));
  r := coalesce(nullif(p->>'ref',''), 'ZVC-' || to_char(now(), 'YYMMDD-HH24MISS'));
  insert into applications (ref, full_name, phone, nrc, course_id, intake, data)
  values (r, trim(p->>'full_name'), p->>'phone', p->>'nrc', p->>'course_id', nullif(p->>'intake','')::date, p)
  on conflict (ref) do nothing;
  return r;
end $$;

-- Students sign in with their name (full name or surname) and student number, e.g. 01/2027.
create or replace function public.student_login(p_name text, p_no text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare no text := public._norm_no(p_no); s students;
begin
  -- failures return {"error": ...} instead of raising, so the failed try is still recorded for the lockout
  if public._too_many('stu:' || no, 5) then
    return jsonb_build_object('error', 'Too many tries. Please wait 15 minutes, or ask the college office for help.');
  end if;
  select * into s from students where student_no = no;
  if s.id is null or not (public._norm(p_name) = public._norm(s.full_name)
       or public._norm(p_name) = public._norm(regexp_replace(s.full_name, '^.*\s', ''))) then
    insert into login_attempts (key) values ('stu:' || no);
    return jsonb_build_object('error', 'That name and student number don''t match. Check your admission form.');
  end if;
  delete from login_attempts where key = 'stu:' || no;
  return public._student_json(s.id);
end $$;

-- ---------------------------------------------------------------- admin
create or replace function public.admin_has_password() returns boolean
language sql security definer set search_path = public as $$ select exists (select 1 from admin_settings) $$;

-- The very first password entered becomes the admin password. Returns {"token": ...} or {"error": ...}.
drop function if exists public.admin_login(text);
create or replace function public.admin_login(p_pass text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare h text; t text;
begin
  if public._too_many('admin', 10) then
    return jsonb_build_object('error', 'Too many wrong passwords. Please wait 15 minutes.');
  end if;
  select pass_hash into h from admin_settings where id = 1;
  if h is null then
    if length(coalesce(p_pass,'')) < 8 then return jsonb_build_object('error', 'Choose an admin password of at least 8 characters.'); end if;
    insert into admin_settings (id, pass_hash) values (1, crypt(p_pass, gen_salt('bf')));
  elsif crypt(coalesce(p_pass,''), h) <> h then
    insert into login_attempts (key) values ('admin');
    return jsonb_build_object('error', 'Wrong admin password.');
  end if;
  delete from admin_sessions where expires_at < now();
  delete from login_attempts where at < now() - interval '1 day';
  t := encode(gen_random_bytes(24), 'hex');
  insert into admin_sessions (token, expires_at) values (t, now() + interval '12 hours');
  return jsonb_build_object('token', t);
end $$;

create or replace function public.admin_logout(p_token text) returns void
language sql security definer set search_path = public as $$ delete from admin_sessions where token = p_token $$;

create or replace function public.admin_change_password(p_token text, p_old text, p_new text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare h text;
begin
  perform public._admin(p_token);
  select pass_hash into h from admin_settings where id = 1;
  if crypt(coalesce(p_old,''), h) <> h then raise exception 'The current password is wrong.' using errcode='P0001'; end if;
  if length(coalesce(p_new,'')) < 8 then raise exception 'Choose a password of at least 8 characters.' using errcode='P0001'; end if;
  update admin_settings set pass_hash = crypt(p_new, gen_salt('bf')), updated_at = now() where id = 1;
  delete from admin_sessions where token <> p_token;   -- sign out everyone else
end $$;

create or replace function public.admin_dashboard(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d date := (now() at time zone 'Africa/Lusaka')::date;
begin
  perform public._admin(p_token);
  return jsonb_build_object(
    'students',        (select count(*) from students),
    'enrolments',      (select count(*) from enrolments),
    'apps_pending',    (select count(*) from applications where status = 'pending'),
    'apps_total',      (select count(*) from applications),
    'visits_today',    (select count(*) from visits where (at at time zone 'Africa/Lusaka')::date = d),
    'visits_7d',       (select count(*) from visits where at > now() - interval '7 days'),
    'visits_30d',      (select count(*) from visits where at > now() - interval '30 days'),
    'visits_total',    (select count(*) from visits),
    'visitors_today',  (select count(distinct visitor) from visits where (at at time zone 'Africa/Lusaka')::date = d),
    'visitors_30d',    (select count(distinct visitor) from visits where at > now() - interval '30 days'),
    'visitors_total',  (select count(distinct visitor) from visits),
    'mobile_30d',      (select count(*) from visits where device = 'phone' and at > now() - interval '30 days'),
    'by_day',  coalesce((select jsonb_agg(jsonb_build_object('day', g::date, 'visits',
                 (select count(*) from visits v where (v.at at time zone 'Africa/Lusaka')::date = g::date)) order by g)
               from generate_series(d - 29, d, interval '1 day') g), '[]'),
    'pages',   coalesce((select jsonb_agg(x) from (select page, count(*) n from visits where at > now() - interval '30 days'
               group by page order by n desc limit 8) x), '[]'),
    'sources', coalesce((select jsonb_agg(x) from (select coalesce(nullif(referrer,''),'Direct / WhatsApp') src, count(*) n from visits
               where at > now() - interval '30 days' group by 1 order by n desc limit 6) x), '[]'),
    'classes', coalesce((select jsonb_agg(x) from (select course_id, intake, count(*) n from enrolments group by 1,2 order by 2,1) x), '[]')
  );
end $$;

create or replace function public.admin_students(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform public._admin(p_token);
  return coalesce((select jsonb_agg(public._student_json(id) order by year, seq) from students), '[]');
end $$;

-- p: {full_name, phone, nrc, email, dob, sex, address, kin_name, kin_phone, notes, course_id, intake}
create or replace function public.admin_register_student(p_token text, p jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sid bigint;
begin
  perform public._admin(p_token);
  sid := public._new_student(p);
  if coalesce(p->>'course_id','') <> '' and coalesce(p->>'intake','') <> '' then
    insert into enrolments (student_id, course_id, intake) values (sid, p->>'course_id', (p->>'intake')::date);
  end if;
  return public._student_json(sid);
end $$;

create or replace function public.admin_add_enrolment(p_token text, p_no text, p_course text, p_intake date) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sid bigint;
begin
  perform public._admin(p_token);
  select id into sid from students where student_no = public._norm_no(p_no);
  if sid is null then raise exception 'No student with that number.' using errcode='P0001'; end if;
  insert into enrolments (student_id, course_id, intake) values (sid, p_course, p_intake) on conflict do nothing;
  return public._student_json(sid);
end $$;

create or replace function public.admin_remove_enrolment(p_token text, p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
begin perform public._admin(p_token); delete from enrolments where id = p_id; end $$;

create or replace function public.admin_update_student(p_token text, p_no text, p jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare sid bigint;
begin
  perform public._admin(p_token);
  update students set
    full_name = coalesce(nullif(regexp_replace(trim(p->>'full_name'), '\s+', ' ', 'g'),''), full_name),
    phone = coalesce(p->>'phone', phone), nrc = coalesce(p->>'nrc', nrc), email = coalesce(p->>'email', email)
  where student_no = public._norm_no(p_no) returning id into sid;
  if sid is null then raise exception 'No student with that number.' using errcode='P0001'; end if;
  return public._student_json(sid);
end $$;

create or replace function public.admin_applications(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform public._admin(p_token);
  return coalesce((select jsonb_agg(jsonb_build_object('id', a.id, 'ref', a.ref, 'full_name', a.full_name, 'phone', a.phone,
    'nrc', a.nrc, 'course_id', a.course_id, 'intake', a.intake, 'status', a.status, 'data', a.data, 'created_at', a.created_at,
    'student_no', (select student_no from students s where s.id = a.student_id)) order by a.created_at desc)
    from applications a), '[]');
end $$;

-- Admit: reuses the student number if this NRC is already registered (a second course), otherwise gives the next number.
create or replace function public.admin_admit(p_token text, p_app bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare a applications; sid bigint;
begin
  perform public._admin(p_token);
  select * into a from applications where id = p_app for update;
  if a.id is null then raise exception 'Application not found.' using errcode='P0001'; end if;
  if a.status = 'admitted' then return public._student_json(a.student_id); end if;
  if coalesce(a.nrc,'') <> '' then
    select id into sid from students where public._norm(nrc) = public._norm(a.nrc) order by id limit 1;
  end if;
  if sid is null then sid := public._new_student(a.data); end if;
  if a.course_id is not null and a.intake is not null then
    insert into enrolments (student_id, course_id, intake) values (sid, a.course_id, a.intake) on conflict do nothing;
  end if;
  update applications set status = 'admitted', student_id = sid where id = a.id;
  return public._student_json(sid);
end $$;

create or replace function public.admin_decline(p_token text, p_app bigint) returns void
language plpgsql security definer set search_path = public as $$
begin perform public._admin(p_token); update applications set status = 'declined' where id = p_app and status = 'pending'; end $$;

-- ---------------------------------------------------------------- who may call what
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.log_visit(text, text, text, text)                 to anon, authenticated;
grant execute on function public.submit_application(jsonb)                         to anon, authenticated;
grant execute on function public.student_login(text, text)                         to anon, authenticated;
grant execute on function public.admin_has_password()                              to anon, authenticated;
grant execute on function public.admin_login(text)                                 to anon, authenticated;
grant execute on function public.admin_logout(text)                                to anon, authenticated;
grant execute on function public.admin_change_password(text, text, text)           to anon, authenticated;
grant execute on function public.admin_dashboard(text)                             to anon, authenticated;
grant execute on function public.admin_students(text)                              to anon, authenticated;
grant execute on function public.admin_register_student(text, jsonb)               to anon, authenticated;
grant execute on function public.admin_add_enrolment(text, text, text, date)       to anon, authenticated;
grant execute on function public.admin_remove_enrolment(text, bigint)              to anon, authenticated;
grant execute on function public.admin_update_student(text, text, jsonb)           to anon, authenticated;
grant execute on function public.admin_applications(text)                          to anon, authenticated;
grant execute on function public.admin_admit(text, bigint)                         to anon, authenticated;
grant execute on function public.admin_decline(text, bigint)                       to anon, authenticated;

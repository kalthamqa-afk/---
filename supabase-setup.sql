-- ============================================================
-- موقع قسم اللغة العربية — إعداد قاعدة البيانات في Supabase
-- يُنفَّذ مرة واحدة من SQL Editor. لا يمسّ جداول نظام رصد الواجبات.
-- كل الجداول تبدأ بـ ar_ وكل المخازن تبدأ بـ ar-
-- ============================================================

-- 1) جدول الصلاحيات الخاصة (المنسقة، المديرة، الموجّهة...)
create table if not exists public.ar_roles(
  email text primary key,
  role  text not null check (role in ('owner','editor','principal','deputy','supervisor')),
  name  text default ''
);
insert into public.ar_roles(email,role,name)
values ('k.ali05011@education.qa','owner','أ. كلثم عبدالرحمن')
on conflict (email) do update set role='owner';

-- 2) دوال معرفة صلاحية المستخدم الحالي
create or replace function public.ar_role() returns text
language sql stable security definer set search_path = public as $$
  select coalesce(
    (select role from public.ar_roles where lower(email) = lower(auth.jwt()->>'email')),
    case when lower(auth.jwt()->>'email') like '%@education.qa' then 'visitor' end)
$$;
create or replace function public.ar_me() returns json
language sql stable security definer set search_path = public as $$
  select json_build_object(
    'role',  public.ar_role(),
    'name',  (select name from public.ar_roles where lower(email) = lower(auth.jwt()->>'email')),
    'email', lower(auth.jwt()->>'email'))
$$;
revoke all on function public.ar_role() from public, anon;
revoke all on function public.ar_me()   from public, anon;
grant execute on function public.ar_role() to authenticated;
grant execute on function public.ar_me()   to authenticated;

-- 3) جداول الموقع
create table if not exists public.ar_items(
  id text primary key,
  data jsonb not null,
  sensitive boolean not null default false,   -- أسماء الطالبات والاختبارات
  updated_at timestamptz not null default now()
);
create table if not exists public.ar_docs(
  id text primary key, title text, html text,
  updated_at timestamptz not null default now()
);
create table if not exists public.ar_config(
  id text primary key, data jsonb not null,
  updated_at timestamptz not null default now()
);

alter table public.ar_roles  enable row level security;
alter table public.ar_items  enable row level security;
alter table public.ar_docs   enable row level security;
alter table public.ar_config enable row level security;

-- 4) قواعد الصلاحيات
drop policy if exists ar_items_read  on public.ar_items;
drop policy if exists ar_items_write on public.ar_items;
create policy ar_items_read on public.ar_items for select to authenticated
  using (public.ar_role() is not null
         and (not sensitive or public.ar_role() in ('owner','editor','principal','deputy','supervisor')));
create policy ar_items_write on public.ar_items for all to authenticated
  using (public.ar_role() in ('owner','editor'))
  with check (public.ar_role() in ('owner','editor'));

drop policy if exists ar_docs_read  on public.ar_docs;
drop policy if exists ar_docs_write on public.ar_docs;
create policy ar_docs_read on public.ar_docs for select to authenticated
  using (public.ar_role() is not null);
create policy ar_docs_write on public.ar_docs for all to authenticated
  using (public.ar_role() in ('owner','editor'))
  with check (public.ar_role() in ('owner','editor'));

drop policy if exists ar_config_read  on public.ar_config;
drop policy if exists ar_config_write on public.ar_config;
create policy ar_config_read on public.ar_config for select to authenticated
  using (public.ar_role() is not null);
create policy ar_config_write on public.ar_config for all to authenticated
  using (public.ar_role() = 'owner')
  with check (public.ar_role() = 'owner');

drop policy if exists ar_roles_read  on public.ar_roles;
drop policy if exists ar_roles_write on public.ar_roles;
create policy ar_roles_read on public.ar_roles for select to authenticated
  using (public.ar_role() = 'owner' or lower(email) = lower(auth.jwt()->>'email'));
create policy ar_roles_write on public.ar_roles for all to authenticated
  using (public.ar_role() = 'owner')
  with check (public.ar_role() = 'owner');

-- 5) مخزن الملفات: ar-files خاص (الملفات الأصلية)، ar-img للصور داخل المستندات والشعار
insert into storage.buckets(id, name, public) values ('ar-files','ar-files', false)
  on conflict (id) do nothing;
insert into storage.buckets(id, name, public) values ('ar-img','ar-img', true)
  on conflict (id) do nothing;

drop policy if exists "ar files read"   on storage.objects;
drop policy if exists "ar files insert" on storage.objects;
drop policy if exists "ar files update" on storage.objects;
drop policy if exists "ar files delete" on storage.objects;
create policy "ar files read" on storage.objects for select to authenticated
  using (bucket_id in ('ar-files','ar-img') and public.ar_role() is not null);
create policy "ar files insert" on storage.objects for insert to authenticated
  with check (bucket_id in ('ar-files','ar-img') and public.ar_role() in ('owner','editor'));
create policy "ar files update" on storage.objects for update to authenticated
  using (bucket_id in ('ar-files','ar-img') and public.ar_role() in ('owner','editor'));
create policy "ar files delete" on storage.objects for delete to authenticated
  using (bucket_id in ('ar-files','ar-img') and public.ar_role() in ('owner','editor'));

-- 6) التحديث الفوري بين الأجهزة
do $$ begin
  alter publication supabase_realtime add table public.ar_items;
exception when others then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.ar_config;
exception when others then null; end $$;

-- انتهى. يجب أن تظهر رسالة Success.

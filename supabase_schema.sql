-- AutoMix: run this in the SQL Editor of a BRAND-NEW Supabase project.
create extension if not exists pgcrypto;

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.employee_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  brand text,
  kind text not null check (kind in ('new_part','used_part','accessory')),
  condition text not null default 'new' check (condition in ('new','used')),
  price numeric(12,2) not null default 0 check (price >= 0),
  part_number text,
  compatibility text,
  stock integer not null default 0 check (stock >= 0),
  description text,
  image_url text,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.vehicles (
  id uuid primary key default gen_random_uuid(),
  make text not null,
  model text not null,
  year integer not null check (year between 1950 and 2100),
  condition text not null default 'used' check (condition in ('new','used')),
  price numeric(12,2) not null default 0 check (price >= 0),
  mileage integer check (mileage is null or mileage >= 0),
  trim text,
  phone text,
  description text,
  image_url text,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  item_id text,
  customer_name text not null,
  phone text not null,
  email text,
  message text,
  status text not null default 'new' check (status in ('new','contacted','completed','cancelled')),
  created_at timestamptz not null default now()
);

create index if not exists products_active_idx on public.products(active, created_at desc);
create index if not exists vehicles_active_idx on public.vehicles(active, created_at desc);
create index if not exists orders_created_idx on public.orders(created_at desc);

alter table public.admin_users enable row level security;
alter table public.employee_users enable row level security;
alter table public.products enable row level security;
alter table public.vehicles enable row level security;
alter table public.orders enable row level security;

-- Helpers are SECURITY DEFINER to avoid recursive role-table RLS checks.
create or replace function public.is_automix_admin() returns boolean
language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.admin_users where user_id = auth.uid()); $$;
create or replace function public.is_automix_staff() returns boolean
language sql stable security definer set search_path = public
as $$ select public.is_automix_admin() or exists(select 1 from public.employee_users where user_id = auth.uid()); $$;
revoke all on function public.is_automix_admin() from public;
revoke all on function public.is_automix_staff() from public;
grant execute on function public.is_automix_admin() to anon, authenticated;
grant execute on function public.is_automix_staff() to anon, authenticated;

-- Public catalog reads only active listings. Admins can manage all listings.
drop policy if exists "public read active products" on public.products;
create policy "public read active products" on public.products for select using (active = true or public.is_automix_admin());
drop policy if exists "admin manage products" on public.products;
create policy "admin manage products" on public.products for all to authenticated using (public.is_automix_admin()) with check (public.is_automix_admin());

drop policy if exists "public read active vehicles" on public.vehicles;
create policy "public read active vehicles" on public.vehicles for select using (active = true or public.is_automix_admin());
drop policy if exists "admin manage vehicles" on public.vehicles;
create policy "admin manage vehicles" on public.vehicles for all to authenticated using (public.is_automix_admin()) with check (public.is_automix_admin());

-- Anyone may submit a request; only staff can read; only admins can change/delete.
drop policy if exists "public submit orders" on public.orders;
create policy "public submit orders" on public.orders for insert to anon, authenticated with check (true);
drop policy if exists "staff read orders" on public.orders;
create policy "staff read orders" on public.orders for select to authenticated using (public.is_automix_staff());
drop policy if exists "staff update orders" on public.orders;
create policy "staff update orders" on public.orders for update to authenticated using (public.is_automix_staff()) with check (public.is_automix_staff());
drop policy if exists "admin delete orders" on public.orders;
create policy "admin delete orders" on public.orders for delete to authenticated using (public.is_automix_admin());

-- Role tables are only readable by the signed-in user for membership verification.
drop policy if exists "user can read own admin membership" on public.admin_users;
create policy "user can read own admin membership" on public.admin_users for select to authenticated using (user_id = auth.uid());
drop policy if exists "user can read own employee membership" on public.employee_users;
create policy "user can read own employee membership" on public.employee_users for select to authenticated using (user_id = auth.uid());

-- Public image bucket. Admin-only uploads/updates/deletes; public read.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('automix-images','automix-images',true,10485760,array['image/jpeg','image/png','image/webp'])
on conflict (id) do nothing;
drop policy if exists "public read automix images" on storage.objects;
create policy "public read automix images" on storage.objects for select using (bucket_id = 'automix-images');
drop policy if exists "admin upload automix images" on storage.objects;
create policy "admin upload automix images" on storage.objects for insert to authenticated with check (bucket_id = 'automix-images' and public.is_automix_admin());
drop policy if exists "admin update automix images" on storage.objects;
create policy "admin update automix images" on storage.objects for update to authenticated using (bucket_id = 'automix-images' and public.is_automix_admin()) with check (bucket_id = 'automix-images' and public.is_automix_admin());
drop policy if exists "admin delete automix images" on storage.objects;
create policy "admin delete automix images" on storage.objects for delete to authenticated using (bucket_id = 'automix-images' and public.is_automix_admin());

-- After creating the first Auth user in Supabase, replace the UUID below and run:
-- insert into public.admin_users(user_id) values ('YOUR-AUTH-USER-UUID');

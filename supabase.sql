create extension if not exists "pgcrypto";

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  description text,
  price numeric(12, 2) not null check (price >= 0),
  image_url text,
  image_path text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.site_settings (
  key text primary key,
  phone text,
  email text,
  facebook_url text,
  qr_image_url text,
  qr_image_path text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.site_settings add column if not exists qr_image_url text;
alter table public.site_settings add column if not exists qr_image_path text;

create or replace function public.set_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

drop trigger if exists products_set_updated_at on public.products;
create trigger products_set_updated_at
before update on public.products
for each row
execute function public.set_updated_at();

drop trigger if exists site_settings_set_updated_at on public.site_settings;
create trigger site_settings_set_updated_at
before update on public.site_settings
for each row
execute function public.set_updated_at();

insert into public.site_settings (key)
values ('global')
on conflict (key) do nothing;

-- The public (anon) key is visible to every visitor. Only the server, which uses
-- the service role key, may read or change these tables.
alter table public.products enable row level security;
alter table public.site_settings enable row level security;
revoke all on public.products from anon, authenticated;
revoke all on public.site_settings from anon, authenticated;

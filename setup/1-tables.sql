-- Run once in Supabase: SQL Editor > New query > paste all of this > Run.

-- The only people allowed to see anything. Rows are added by 2-members.sql.
create table public.members (
  user_id uuid primary key references auth.users on delete cascade,
  name text not null check (length(name) between 1 and 30)
);

create table public.expenses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references public.members on delete cascade,
  amount numeric(12,2) not null check (amount > 0),
  cat text not null check (length(cat) <= 20),
  date date not null,
  note text not null default '' check (length(note) <= 120),
  created_at timestamptz not null default now()
);

create table public.budgets (
  user_id uuid not null default auth.uid() references public.members on delete cascade,
  month text not null check (month ~ '^\d{4}-\d{2}$'),
  total numeric(12,2) not null default 0 check (total >= 0),
  cats jsonb not null default '{}',
  primary key (user_id, month)
);

create function public.is_member() returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.members where user_id = auth.uid()) $$;

alter table public.members enable row level security;
alter table public.expenses enable row level security;
alter table public.budgets enable row level security;

revoke all on public.members, public.expenses, public.budgets from anon, authenticated;
grant select on public.members to authenticated;
grant select, insert, update, delete on public.expenses, public.budgets to authenticated;

-- Members see everything. Each person changes only their own rows.
create policy see on public.members for select to authenticated using (public.is_member());

create policy see on public.expenses for select to authenticated using (public.is_member());
create policy add on public.expenses for insert to authenticated with check (user_id = auth.uid() and public.is_member());
create policy edit on public.expenses for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy remove on public.expenses for delete to authenticated using (user_id = auth.uid());

create policy see on public.budgets for select to authenticated using (public.is_member());
create policy add on public.budgets for insert to authenticated with check (user_id = auth.uid() and public.is_member());
create policy edit on public.budgets for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy remove on public.budgets for delete to authenticated using (user_id = auth.uid());

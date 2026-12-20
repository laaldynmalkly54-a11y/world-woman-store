-- World Woman Store loyalty foundation
-- Separate migration; does not alter the live storefront until executed.
alter table public.orders
  add column if not exists customer_user_id uuid references auth.users(id) on delete set null,
  add column if not exists loyalty_points_redeemed integer not null default 0,
  add column if not exists loyalty_discount numeric not null default 0;

create table if not exists public.loyalty_transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  order_id uuid references public.orders(id) on delete set null,
  points_delta integer not null,
  reason text not null check (reason in ('earned','redeemed')),
  created_at timestamptz not null default now()
);

create unique index if not exists loyalty_one_action_per_order_reason
on public.loyalty_transactions(order_id,reason) where order_id is not null;

alter table public.loyalty_transactions enable row level security;
drop policy if exists "Customers can read their own loyalty history" on public.loyalty_transactions;
create policy "Customers can read their own loyalty history"
on public.loyalty_transactions for select to authenticated using (user_id = auth.uid());


-- Prevent a customer from assigning an order to another customer's account.
create or replace function public.guard_order_customer_user_id()
returns trigger language plpgsql security definer set search_path = public as $
begin
  if new.customer_user_id is distinct from auth.uid() then
    raise exception 'customer_user_id must match the signed-in customer';
  end if;
  return new;
end;
$;

drop trigger if exists guard_order_customer_user_id_trigger on public.orders;
create trigger guard_order_customer_user_id_trigger
before insert or update of customer_user_id on public.orders
for each row execute function public.guard_order_customer_user_id();

create or replace function public.award_loyalty_points_on_delivery()
returns trigger language plpgsql security definer set search_path = public as $$
declare earned integer;
begin
 if new.status = 'تم التسليم' and old.status is distinct from 'تم التسليم'
    and new.customer_user_id is not null then
   earned := floor(greatest(new.total - coalesce(new.loyalty_discount,0),0)/1000)*10;
   if earned > 0 then
    insert into public.loyalty_transactions(user_id,order_id,points_delta,reason)
    values(new.customer_user_id,new.id,earned,'earned') on conflict do nothing;
   end if;
 end if;
 return new;
end; $$;

drop trigger if exists award_loyalty_points_after_delivery on public.orders;
create trigger award_loyalty_points_after_delivery after update of status on public.orders
for each row execute function public.award_loyalty_points_on_delivery();

create or replace function public.redeem_loyalty_points(p_order_id uuid,p_points integer)
returns table(new_total numeric,discount_amount numeric,points_balance integer)
language plpgsql security definer set search_path = public as $$
declare v_user uuid := auth.uid(); v_order public.orders%rowtype; v_balance integer; v_discount numeric;
begin
 if v_user is null then raise exception 'Sign in required'; end if;
 -- Serialize redemptions for this customer to prevent concurrent overspending.
 perform pg_advisory_xact_lock(hashtextextended(v_user::text, 0));
 if p_points is null or p_points < 100 or mod(p_points,100) <> 0 then raise exception 'Points must be multiples of 100'; end if;
 select * into v_order from public.orders where id=p_order_id and customer_user_id=v_user for update;
 if not found then raise exception 'Order not found'; end if;
 if v_order.status in ('تم التسليم','ملغي','ملغى','غير مستلم') then raise exception 'Order cannot redeem points'; end if;
 if coalesce(v_order.loyalty_points_redeemed,0)>0 then raise exception 'Points already redeemed'; end if;
 select coalesce(sum(points_delta),0)::integer into v_balance from public.loyalty_transactions where user_id=v_user;
 if v_balance < p_points then raise exception 'Insufficient points'; end if;
 v_discount := (p_points/100)*10;
 if v_discount <= 0 or v_discount >= v_order.total then raise exception 'Invalid discount'; end if;
 insert into public.loyalty_transactions(user_id,order_id,points_delta,reason)
 values(v_user,p_order_id,-p_points,'redeemed');
 update public.orders set total=total-v_discount,loyalty_points_redeemed=p_points,loyalty_discount=v_discount where id=p_order_id;
 return query select v_order.total-v_discount,v_discount,v_balance-p_points;
end; $$;

revoke all on function public.redeem_loyalty_points(uuid,integer) from public;
grant execute on function public.redeem_loyalty_points(uuid,integer) to authenticated;

create or replace function public.get_my_loyalty_balance()
returns integer language sql security definer set search_path = public as $$
 select coalesce(sum(points_delta),0)::integer from public.loyalty_transactions where user_id=auth.uid();
$$;
revoke all on function public.get_my_loyalty_balance() from public;
grant execute on function public.get_my_loyalty_balance() to authenticated;

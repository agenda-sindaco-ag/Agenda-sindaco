-- Aggiornamento 2: riservatezza dei membri (email e ruoli non visibili agli altri)
alter table public.membri add column if not exists id uuid not null default gen_random_uuid();
create unique index if not exists membri_id_idx on public.membri(id);

drop policy if exists mem_leggi on public.membri;
drop policy if exists mem_gestisci on public.membri;
create policy mem_leggi on public.membri for select to authenticated
  using (user_id = auth.uid() or public.mio_ruolo() = 'proprietario');
create policy mem_gestisci on public.membri for all to authenticated
  using (public.mio_ruolo() = 'proprietario') with check (public.mio_ruolo() = 'proprietario');

create or replace function public.nomi_membri() returns table(user_id uuid, nome text)
language sql stable security definer set search_path = public as $$
  select m.user_id, m.nome from public.membri m where m.user_id is not null and public.mio_ruolo() is not null
$$;

create or replace function public.elenco_membri() returns table(id uuid, nome text, ruolo text, entrato boolean, email text, sono_io boolean)
language sql stable security definer set search_path = public as $$
  select m.id, m.nome,
    case when m.ruolo = 'proprietario' then 'amministratore' else m.ruolo end,
    m.user_id is not null,
    case when public.mio_ruolo() = 'proprietario' or m.user_id = auth.uid() then m.email end,
    coalesce(m.user_id = auth.uid(), false)
  from public.membri m
  where public.e_admin() and (m.ruolo <> 'proprietario' or m.user_id = auth.uid())
  order by m.nome
$$;

create or replace function public.aggiungi_membro(p_email text, p_nome text, p_ruolo text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.e_admin() then raise exception 'non autorizzato' using errcode = '42501'; end if;
  if p_ruolo not in ('amministratore','collaboratore','lettore') then raise exception 'ruolo non valido'; end if;
  insert into public.membri(email, nome, ruolo) values (lower(trim(p_email)), coalesce(trim(p_nome), ''), p_ruolo)
  on conflict (email) do update
    set nome = case when excluded.nome <> '' then excluded.nome else membri.nome end,
        ruolo = case when membri.ruolo = 'proprietario' then membri.ruolo else excluded.ruolo end;
end $$;

create or replace function public.cambia_membro(p_id uuid, p_ruolo text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.e_admin() then raise exception 'non autorizzato' using errcode = '42501'; end if;
  if p_ruolo not in ('amministratore','collaboratore','lettore') then raise exception 'ruolo non valido'; end if;
  update public.membri set ruolo = p_ruolo where id = p_id and ruolo <> 'proprietario' and user_id is distinct from auth.uid();
end $$;

create or replace function public.togli_membro(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.e_admin() then raise exception 'non autorizzato' using errcode = '42501'; end if;
  delete from public.membri where id = p_id and ruolo <> 'proprietario' and user_id is distinct from auth.uid();
end $$;

grant execute on function public.nomi_membri(), public.elenco_membri(), public.aggiungi_membro(text, text, text),
  public.cambia_membro(uuid, text), public.togli_membro(uuid) to authenticated;

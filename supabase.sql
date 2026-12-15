-- Agenda del Sindaco: tabelle e permessi per Supabase
-- Incollare tutto nel SQL Editor e premere Run. Si può rilanciare senza danni.

-- 1. Chi può entrare e con quale ruolo
create table if not exists public.membri (
  email      text primary key,
  user_id    uuid unique,
  nome       text not null default '',
  ruolo      text not null default 'lettore'
             check (ruolo in ('proprietario','amministratore','collaboratore','lettore')),
  aggiunto   timestamptz not null default now()
);
alter table public.membri enable row level security;

-- 2. Tutti i dati dell'agenda (impegni, impostazioni, proposte...)
create table if not exists public.documenti (
  collezione text not null,
  id         text not null,
  dati       jsonb not null default '{}'::jsonb,
  aggiornato timestamptz not null default now(),
  autore     uuid default auth.uid(),
  primary key (collezione, id)
);
alter table public.documenti enable row level security;

-- 3. Il ruolo di chi è collegato (nessuno se non è tra i membri)
create or replace function public.mio_ruolo() returns text
language sql stable security definer set search_path = public as $$
  select ruolo from public.membri
  where user_id = auth.uid() or lower(email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  order by (user_id = auth.uid()) desc nulls last limit 1
$$;

create or replace function public.e_admin() returns boolean
language sql stable as $$ select coalesce(public.mio_ruolo() in ('proprietario','amministratore'), false) $$;

create or replace function public.e_staff() returns boolean
language sql stable as $$ select coalesce(public.mio_ruolo() in ('proprietario','amministratore','collaboratore'), false) $$;

-- 4. Al primo accesso: collega l'account all'email invitata.
--    Se non c'è ancora nessun membro, chi entra per primo diventa proprietario.
create or replace function public.entra(p_nome text default null) returns text
language plpgsql security definer set search_path = public as $$
declare v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
begin
  if auth.uid() is null or v_email = '' then return null; end if;
  perform pg_advisory_xact_lock(4242);
  if not exists (select 1 from public.membri) then
    insert into public.membri(email, user_id, nome, ruolo)
    values (v_email, auth.uid(), coalesce(nullif(trim(p_nome), ''), split_part(v_email, '@', 1)), 'proprietario');
  else
    update public.membri set user_id = auth.uid(),
      nome = case when nome = '' then coalesce(nullif(trim(p_nome), ''), split_part(v_email, '@', 1)) else nome end
    where lower(email) = v_email and (user_id is null or user_id = auth.uid());
  end if;
  return public.mio_ruolo();
end $$;
grant execute on function public.entra(text) to authenticated;
grant execute on function public.mio_ruolo() to authenticated;

-- 5. Regole di lettura e scrittura
create or replace function public.puo_leggere(c text, i text) returns boolean
language sql stable as $$
  select case
    when public.mio_ruolo() is null then false
    when c in ('proposte','bozze') then public.e_staff() or (c = 'proposte' and i = auth.uid()::text)
    else true end
$$;

create or replace function public.puo_scrivere(c text, i text, d jsonb) returns boolean
language sql stable as $$
  select case
    when public.mio_ruolo() is null then false
    when c in ('eventi','config') then public.e_admin()
    when c in ('proposte','commenti','persone') then public.e_staff() or i = auth.uid()::text
    when c = 'adesioni' then public.e_staff() or (d ->> 'uid') = auth.uid()::text
    else public.e_staff() end
$$;

drop policy if exists doc_leggi on public.documenti;
drop policy if exists doc_nuovo on public.documenti;
drop policy if exists doc_modifica on public.documenti;
drop policy if exists doc_elimina on public.documenti;
create policy doc_leggi    on public.documenti for select to authenticated using (public.puo_leggere(collezione, id));
create policy doc_nuovo    on public.documenti for insert to authenticated with check (public.puo_scrivere(collezione, id, dati));
create policy doc_modifica on public.documenti for update to authenticated using (public.puo_scrivere(collezione, id, dati)) with check (public.puo_scrivere(collezione, id, dati));
create policy doc_elimina  on public.documenti for delete to authenticated using (public.puo_scrivere(collezione, id, dati));

drop policy if exists mem_leggi on public.membri;
drop policy if exists mem_gestisci on public.membri;
create policy mem_leggi    on public.membri for select to authenticated using (public.mio_ruolo() is not null);
create policy mem_gestisci on public.membri for all    to authenticated using (public.e_admin()) with check (public.e_admin());

grant select, insert, update, delete on public.documenti, public.membri to authenticated;

-- 6. Aggiornamenti in tempo reale
alter table public.documenti replica identity full;
do $$ begin
  alter publication supabase_realtime add table public.documenti;
exception when duplicate_object then null; end $$;

-- 7. Locandine (immagini e PDF)
insert into storage.buckets (id, name, public) values ('locandine', 'locandine', true)
on conflict (id) do nothing;
drop policy if exists loc_carica on storage.objects;
create policy loc_carica on storage.objects for insert to authenticated
  with check (bucket_id = 'locandine' and public.mio_ruolo() is not null);
-- Aggiornamento 1: «La mia agenda» (appuntamenti personali, appunti, documenti)
-- Ogni voce ha una visibilità: privato (solo chi la scrive), istituzionale (Giunta e segreteria), pubblico (tutti i membri).
-- Incollare nel SQL Editor e premere Run. Si può rilanciare senza danni.

create or replace function public.puo_leggere(c text, i text, d jsonb) returns boolean
language sql stable as $$
  select case
    when public.mio_ruolo() is null then false
    when c in ('proposte','bozze') then public.e_staff() or (c = 'proposte' and i = auth.uid()::text)
    when c = 'personale' then split_part(i, '__', 1) = auth.uid()::text
      or (d ->> 'visibilita') = 'pubblico'
      or ((d ->> 'visibilita') = 'istituzionale' and public.e_staff())
    else true end
$$;
drop policy if exists doc_leggi on public.documenti;
create policy doc_leggi on public.documenti for select to authenticated using (public.puo_leggere(collezione, id, dati));

create or replace function public.puo_scrivere(c text, i text, d jsonb) returns boolean
language sql stable as $$
  select case
    when public.mio_ruolo() is null then false
    when c = 'personale' then split_part(i, '__', 1) = auth.uid()::text
    when c in ('eventi','config') then public.e_admin()
    when c in ('proposte','commenti','persone') then public.e_staff() or i = auth.uid()::text
    when c = 'adesioni' then public.e_staff() or (d ->> 'uid') = auth.uid()::text
    else public.e_staff() end
$$;

-- Documenti allegati: spazio privato, una cartella per persona
insert into storage.buckets (id, name, public) values ('documenti', 'documenti', false)
on conflict (id) do nothing;

create or replace function public.documento_visibile(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.documenti d
    where d.collezione = 'personale'
      and d.dati -> 'allegati' @> jsonb_build_array(jsonb_build_object('path', p))
      and ((d.dati ->> 'visibilita') = 'pubblico' or ((d.dati ->> 'visibilita') = 'istituzionale' and public.e_staff())))
    and public.mio_ruolo() is not null
$$;
grant execute on function public.documento_visibile(text) to authenticated;

drop policy if exists doc_mie_carica on storage.objects;
drop policy if exists doc_mie_leggi on storage.objects;
drop policy if exists doc_mie_elimina on storage.objects;
create policy doc_mie_carica on storage.objects for insert to authenticated
  with check (bucket_id = 'documenti' and (storage.foldername(name))[1] = auth.uid()::text and public.mio_ruolo() is not null);
create policy doc_mie_leggi on storage.objects for select to authenticated
  using (bucket_id = 'documenti' and ((storage.foldername(name))[1] = auth.uid()::text or public.documento_visibile(name)));
create policy doc_mie_elimina on storage.objects for delete to authenticated
  using (bucket_id = 'documenti' and (storage.foldername(name))[1] = auth.uid()::text);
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

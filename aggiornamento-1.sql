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

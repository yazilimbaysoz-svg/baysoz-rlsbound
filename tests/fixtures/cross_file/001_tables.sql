-- Baysöz Labs <baysozlabs@proton.me> — cross-file RLS enablement fixture (part 1/2)
CREATE ROLE authenticated NOBYPASSRLS;
CREATE TABLE public.notes (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text);
GRANT SELECT, INSERT ON public.notes TO authenticated;
CREATE POLICY notes_scope ON public.notes FOR ALL TO authenticated
    USING (tenant_id = auth.uid()) WITH CHECK (tenant_id = auth.uid());
